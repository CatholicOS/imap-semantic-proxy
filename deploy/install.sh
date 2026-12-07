#!/usr/bin/env bash
# One-time server setup for imap-semantic-proxy. Run as root from a checkout:
#
#   sudo deploy/install.sh [options]
#
# Options:
#   --deploy-key KEY    Public SSH key CI deploys with (added for imap-proxy-deploy)
#   --tls-cert PATH     Certificate (chain) Dovecot serves; default: doveconf's ssl_cert
#   --tls-key PATH      Its private key; default: doveconf's ssl_key
#   --no-release        Do not deploy this checkout as the first release
#
# Safe to run again: it creates what is missing and leaves an existing config.yaml alone.
# Re-run it after changing deploy/systemd, deploy/imap-semantic-proxy-cert or this script.
#
# It does NOT start the proxy or touch Dovecot: port 993 belongs to Dovecot until the
# cutover in docs/deployment.md. It does start the certificate watcher.
#
# Root never writes into, changes the owner of, or runs anything from paths the deploy
# user controls (/opt/imap-semantic-proxy and its home directory); those steps run as
# the deploy user.
#
# Requires: python3 (3.11+) with venv, curl, sudo, systemd, Dovecot.
set -euo pipefail

BASE=/opt/imap-semantic-proxy
ETC=/etc/imap-semantic-proxy
SERVICE_USER=mail-semantic
DEPLOY_USER=imap-proxy-deploy
API_TOKEN_FILE=/etc/mail-semantic-search/api.token
UNIT_DIR=/etc/systemd/system
REPO=$(cd "$(dirname "$0")/.." && pwd)

deploy_key=
tls_cert=
tls_key=
first_release=1

while [ $# -gt 0 ]; do
    case $1 in
        --deploy-key) deploy_key=$2; shift 2 ;;
        --tls-cert) tls_cert=$2; shift 2 ;;
        --tls-key) tls_key=$2; shift 2 ;;
        --no-release) first_release=0; shift ;;
        -h|--help) sed -n '2,23p' "$0"; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

log() { printf '== %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root"
command -v curl >/dev/null || die "curl not found"
command -v systemctl >/dev/null || die "systemd not found"
python3 -c 'import sys, venv, ensurepip; sys.exit(sys.version_info < (3, 11))' ||
    die "python3 3.11+ with the venv module is required (apt install python3-venv)"

# Dovecot's file settings look like "</etc/dovecot/private/ssl-cert-and-key.pem".
dovecot_file() { doveconf -h "$1" 2>/dev/null | sed 's/^<//'; }
if [ -z "$tls_cert" ] || [ -z "$tls_key" ]; then
    command -v doveconf >/dev/null || die "doveconf not found: pass --tls-cert and --tls-key"
    [ -n "$tls_cert" ] || tls_cert=$(dovecot_file ssl_cert)
    [ -n "$tls_key" ] || tls_key=$(dovecot_file ssl_key)
fi
[ -f "$tls_cert" ] || die "certificate not found: ${tls_cert:-(none)}"
[ -f "$tls_key" ] || die "key not found: ${tls_key:-(none)}"
case $tls_cert$tls_key in *[[:space:]]*) die "certificate paths must not contain spaces" ;; esac

as_deploy() { sudo -u "$DEPLOY_USER" -H "$@"; }

# -- users ----------------------------------------------------------------------------------
log "users"
# Shared with mail-semantic-search, which may have created it already.
id "$SERVICE_USER" >/dev/null 2>&1 ||
    useradd --system --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
id "$DEPLOY_USER" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "$DEPLOY_USER"

if [ -n "$deploy_key" ]; then
    # As the deploy user: root must not follow links in a home directory it does not own.
    # `restrict` turns off forwarding, agent and PTY for this key.
    # shellcheck disable=SC2016 # expanded by the deploy user's shell
    printf 'restrict %s\n' "$deploy_key" | as_deploy sh -c '
        umask 077
        mkdir -p "$HOME/.ssh"
        line=$(cat)
        touch "$HOME/.ssh/authorized_keys"
        grep -qxF "$line" "$HOME/.ssh/authorized_keys" ||
            printf "%s\n" "$line" >>"$HOME/.ssh/authorized_keys"'
fi

# -- directories ----------------------------------------------------------------------------
log "directories"
# The deploy user owns the base folder so it can switch the `current` link. Its parent is
# root's, so the folder itself cannot be swapped; everything inside it is created by the
# deploy user.
install -d -m 755 -o "$DEPLOY_USER" -g "$DEPLOY_USER" "$BASE"
as_deploy sh -c "umask 022; mkdir -p '$BASE/releases'; mkdir -p -m 700 '$BASE/incoming'"
install -d -m 755 -o root -g root "$ETC"

# -- configuration --------------------------------------------------------------------------
log "configuration"
if [ ! -f "$ETC/config.yaml" ]; then
    token=changeme
    if [ -f "$API_TOKEN_FILE" ]; then
        token=$(tr -d '\n' <"$API_TOKEN_FILE")
    else
        log "warning: $API_TOKEN_FILE not found; set semantic.token in $ETC/config.yaml"
    fi
    # Inserted with sed into a quoted YAML string: allow only characters safe in both.
    [[ $token =~ ^[A-Za-z0-9._~+/=-]+$ ]] ||
        die "the API token is empty or has characters other than A-Z a-z 0-9 . _ ~ + / = -"
    umask 077
    sed "s|@API_TOKEN@|$token|" "$REPO/deploy/config/config.yaml.in" >"$ETC/config.yaml"
    umask 022
    log "wrote $ETC/config.yaml"
fi
chown "root:$SERVICE_USER" "$ETC/config.yaml"
chmod 640 "$ETC/config.yaml"

printf 'TLS_CERT_SOURCE=%s\nTLS_KEY_SOURCE=%s\n' "$tls_cert" "$tls_key" >"$ETC/tls-source"
chmod 644 "$ETC/tls-source"
log "certificate source: $tls_cert (key: $tls_key)"

# -- certificate helper and systemd units ---------------------------------------------------
log "systemd units"
install -m 755 -o root -g root "$REPO/deploy/imap-semantic-proxy-cert" \
    /usr/local/sbin/imap-semantic-proxy-cert
install -m 644 "$REPO/deploy/systemd/imap-semantic-proxy.service" "$UNIT_DIR/"
install -m 644 "$REPO/deploy/systemd/imap-semantic-proxy-cert.service" "$UNIT_DIR/"
sed -e "s|@TLS_CERT_SOURCE@|$tls_cert|" -e "s|@TLS_KEY_SOURCE@|$tls_key|" \
    "$REPO/deploy/systemd/imap-semantic-proxy-cert.path" >"$UNIT_DIR/imap-semantic-proxy-cert.path"
chmod 644 "$UNIT_DIR/imap-semantic-proxy-cert.path"
systemctl daemon-reload

# The first copy now, so a configuration check can load it before the cutover.
/usr/local/sbin/imap-semantic-proxy-cert

log "sudo rules for $DEPLOY_USER"
sudoers=$(mktemp)
cat >"$sudoers" <<SUDO
# Installed by imap-semantic-proxy deploy/install.sh. The deploy user may only restart the
# proxy, and only if it already runs (try-restart): a release before the cutover must not
# start it while Dovecot still holds port 993.
$DEPLOY_USER ALL=(root) NOPASSWD: /usr/bin/systemctl try-restart imap-semantic-proxy.service
SUDO
visudo -cqf "$sudoers" || die "generated sudoers file is invalid"
install -m 440 "$sudoers" /etc/sudoers.d/imap-proxy-deploy
rm -f "$sudoers"

# -- release --------------------------------------------------------------------------------
if [ "$first_release" = 1 ] && [ ! -e "$BASE/current" ]; then
    version=bootstrap-$(git -c safe.directory="$REPO" -C "$REPO" describe --tags --always 2>/dev/null || echo local)-$(date -u +%Y%m%d%H%M%S)
    log "release $version from this checkout"
    # Built in a folder only root can write to; the deploy user may read it.
    stage=$(mktemp -d)
    trap 'rm -rf "$stage"' EXIT
    chmod 755 "$stage"
    git -c safe.directory="$REPO" -C "$REPO" archive --format=tar.gz -o "$stage/release.tar.gz" HEAD
    chmod 644 "$stage/release.tar.gz"
    # The same way CI deploys: the deploy user runs release.sh from the tarball.
    tar -xzf "$stage/release.tar.gz" -O deploy/release.sh |
        (cd "$BASE" && as_deploy bash -s -- "$stage/release.tar.gz" "$version")
fi

if [ -e "$BASE/current" ]; then
    log "checking the configuration with the current release"
    (cd "$BASE/current" && sudo -u "$SERVICE_USER" "$BASE/current/venv/bin/python" \
        -m imap_semantic_proxy --check-config -c "$ETC/config.yaml") ||
        die "configuration check failed"
fi

# -- enable ---------------------------------------------------------------------------------
log "enabling the certificate watcher"
systemctl enable --quiet --now imap-semantic-proxy-cert.path
if systemctl is-active --quiet imap-semantic-proxy.service; then
    systemctl restart imap-semantic-proxy.service
    log "restarted imap-semantic-proxy.service"
else
    log "imap-semantic-proxy.service is installed but not started: see the cutover in docs/deployment.md"
fi

log "done"
