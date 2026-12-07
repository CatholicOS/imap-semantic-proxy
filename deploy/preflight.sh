#!/usr/bin/env bash
# Read-only checks before installing imap-semantic-proxy. Changes nothing.
#
#   sudo deploy/preflight.sh
#
# Prints what docs/deployment.md asks you to check: Python, Dovecot's version, certificate
# and listeners, who holds the ports, IPv6, fail2ban, the semantic API, and existing users.
set -uo pipefail

section() { printf '\n== %s\n' "$*"; }
run() { printf '$ %s\n' "$*"; "$@" 2>&1 | sed 's/^/  /'; }
have() { command -v "$1" >/dev/null; }

[ "$(id -u)" -eq 0 ] || echo "note: not root; some checks (doveconf, fail2ban, ss -p) need sudo"

section "system"
run uname -srm
[ -r /etc/os-release ] && run grep -E '^(PRETTY_NAME|VERSION_ID)=' /etc/os-release
run python3 --version
python3 -c 'import sys, venv, ensurepip; sys.exit(sys.version_info < (3, 11))' &&
    echo "  OK: python3 3.11+ with venv and ensurepip" ||
    echo "  PROBLEM: need python3 3.11+ with venv and ensurepip (apt install python3-venv)"
run systemctl --version
have plesk && run plesk version

section "dovecot"
if have doveconf; then
    run dovecot --version
    # Dovecot 2.4 names first; 2.3 used ssl_cert / ssl_key.
    for key in ssl_server_cert_file ssl_server_key_file ssl_cert ssl_key login_trusted_networks protocols; do
        value=$(doveconf -h "$key" 2>/dev/null) && printf '  %s = %s\n' "$key" "$value"
    done
    echo "  imap-login listeners:"
    doveconf -n 2>/dev/null | sed -n '/^service imap-login {/,/^}/p' | sed 's/^/    /'
    echo "  server names with their own certificate (local_name; the proxy serves these too):"
    doveconf -n 2>/dev/null | awk '$1 == "local_name" && $NF == "{" { print "    " $2 }'
    run grep -n 'include' /etc/dovecot/dovecot.conf
    run ls -l /etc/dovecot/conf.d/
    cert=$(doveconf -h ssl_server_cert_file 2>/dev/null)
    [ -n "$cert" ] || cert=$(doveconf -h ssl_cert 2>/dev/null)
    cert=${cert#<}
    if [ -n "$cert" ] && [ -r "$cert" ] && have openssl; then
        echo "  default certificate $cert:"
        openssl x509 -noout -subject -issuer -enddate -ext subjectAltName -in "$cert" 2>&1 |
            sed 's/^/    /'
    fi
else
    echo "  doveconf not found"
fi

section "listening ports (993 imaps, 143 imap, 10143 proxy upstream, 8095 API, 8097 proxy monitoring)"
run ss -ltnp '( sport = :993 or sport = :143 or sport = :10143 or sport = :8095 or sport = :8097 )'

section "IPv6"
run ip -6 addr show scope global
host=$(hostname -f 2>/dev/null || hostname)
have getent && run getent ahosts "$host"

section "fail2ban"
if have fail2ban-client; then
    run fail2ban-client status
    for jail in $(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:\s*//p' | tr ',' ' '); do
        case $jail in *dovecot*|*imap*|*mail*)
            run fail2ban-client get "$jail" ignoreip ;;
        esac
    done
else
    echo "  fail2ban-client not found"
fi

section "semantic API"
run curl -sS --max-time 5 http://127.0.0.1:8095/health
run ls -l /etc/mail-semantic-search/api.token

section "users and existing installation"
for u in mail-semantic imap-proxy-deploy; do
    id "$u" 2>/dev/null | sed 's/^/  /' || echo "  $u: not present"
done
run ls -ld /opt/imap-semantic-proxy /etc/imap-semantic-proxy
run systemctl status --no-pager imap-semantic-proxy.service imap-semantic-proxy-cert.path

echo
echo "preflight done (nothing was changed)"
