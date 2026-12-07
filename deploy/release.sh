#!/usr/bin/env bash
# Install one release and make it current. Runs as the deploy user (imap-proxy-deploy).
#
#   release.sh TARBALL VERSION
#
# TARBALL is a `git archive` of the repository. The release goes to
# /opt/imap-semantic-proxy/releases/VERSION with its own venv; then the `current` link
# moves to it and the proxy restarts, if it runs. If the restarted proxy does not come
# back (its /health endpoint never answers), `current` goes back to the previous release.
#
# A restart ends every open IMAP session; clients reconnect on their own. Before the
# cutover the proxy is not running and the release only installs.
#
# CI runs it from the tarball it uploads:
#   tar -xzf TARBALL -O deploy/release.sh | bash -s -- TARBALL VERSION
set -euo pipefail

BASE=${ISP_BASE:-/opt/imap-semantic-proxy}
KEEP_RELEASES=${KEEP_RELEASES:-5}
HEALTH_URL=${HEALTH_URL:-http://127.0.0.1:8097/health}
HEALTH_DEADLINE_S=${HEALTH_DEADLINE_S:-30}
UNIT=imap-semantic-proxy.service

log() { printf '%s release: %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }
die() { log "error: $*"; exit 1; }

[ $# -eq 2 ] || die "usage: release.sh TARBALL VERSION"
tarball=$(readlink -f "$1")
version=$2
[[ $version =~ ^[A-Za-z0-9._+-]+$ ]] || die "invalid version: $version"
[ -f "$tarball" ] || die "no such tarball: $tarball"

cd "$BASE"
# Files must be readable by the service user, whatever the caller's umask.
umask 022
# One release at a time on this host (a CI deploy and an install.sh bootstrap, say).
exec 9>"$BASE/.release.lock"
flock -w 900 9 || die "another release is still running ($BASE/.release.lock)"

releases=$BASE/releases
dest=$releases/$version
previous=
[ -L "$BASE/current" ] && previous=$(readlink -f "$BASE/current")
[ "$previous" != "$dest" ] || die "$version is already the current release"

# -- build the release in place (venvs cannot be moved), then switch to it ------------------
rm -rf "$dest"
mkdir -p "$dest"
trap 'rm -rf "$dest"' EXIT
log "unpacking $version"
tar -xzf "$tarball" -C "$dest"

log "creating venv"
python3 -m venv "$dest/venv"
"$dest/venv/bin/pip" install --quiet --no-cache-dir --disable-pip-version-check \
    -r "$dest/requirements.txt"
# The service runs `python -m imap_semantic_proxy` from the release folder; make sure the
# package imports with the venv before switching to it.
(cd "$dest" && "$dest/venv/bin/python" -c 'import imap_semantic_proxy.__main__') ||
    die "the release does not import"
chmod -R a+rX "$dest"
trap - EXIT

# -- switch ---------------------------------------------------------------------------------
point_current_at() {
    ln -sfn "$1" "$BASE/current.new"
    mv -Tf "$BASE/current.new" "$BASE/current"
}

restart() { sudo -n systemctl try-restart "$UNIT"; }

rollback() {
    log "rolling back: $*"
    if [ -n "$previous" ]; then
        point_current_at "$previous"
        if restart; then
            log "current is $(basename "$previous") again"
        else
            log "warning: current is $(basename "$previous") again, but restarting the proxy failed"
        fi
    else
        rm -f "$BASE/current"
        log "no previous release; removed the current link"
    fi
    exit 1
}

point_current_at "releases/$version"
log "current is $version"

if systemctl is-active --quiet "$UNIT"; then
    log "restarting the proxy"
    restart || rollback "restart failed (journalctl -u $UNIT)"
    # /health answers once the proxy listens. 503 means Dovecot is down, which a code
    # rollback would not fix.
    status=000
    deadline=$((SECONDS + HEALTH_DEADLINE_S))
    while [ "$SECONDS" -lt "$deadline" ]; do
        systemctl is-active --quiet "$UNIT" || break
        status=$(curl -s -o /dev/null -w '%{http_code}' --connect-timeout 2 --max-time 10 \
            "$HEALTH_URL" || true)
        [ "$status" != 000 ] && break
        sleep 1
    done
    [ "$status" != 000 ] || rollback "the proxy did not come back (journalctl -u $UNIT)"
    [ "$status" = 200 ] || log "warning: $HEALTH_URL returned HTTP $status"
else
    log "the proxy is not running; installed only"
fi

# -- prune ----------------------------------------------------------------------------------
current_real=$(readlink -f "$BASE/current")
mapfile -t old < <(
    find "$releases" -mindepth 1 -maxdepth 1 -type d ! -name '.*' -printf '%T@ %p\n' |
        sort -rn | cut -d' ' -f2- | tail -n +"$((KEEP_RELEASES + 1))"
)
for dir in "${old[@]}"; do
    [ "$dir" = "$current_real" ] || [ "$dir" = "$previous" ] || rm -rf "$dir"
done
# The tarball may sit in a folder the deploy user cannot write to (install.sh).
rm -f "$tarball" 2>/dev/null || true

log "released $version"
