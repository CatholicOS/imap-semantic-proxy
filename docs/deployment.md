# Deploying to production

This runbook moves IMAP over TLS (port 993) on a Plesk server from Dovecot to the proxy:

```
before:  client → :993 Dovecot
after:   client → :993 imap-semantic-proxy → 127.0.0.1:10143 Dovecot
                                └─► 127.0.0.1:8095 semantic API (~ searches)
```

Port 143 (STARTTLS) stays with Dovecot. Clients that use it keep working but get keyword
search only. Roundcube calls the semantic API directly and is not affected.

The steps are ordered so that nothing changes for users until the cutover (step 4), and
the cutover can be undone in about a minute.

## What goes where

| Path | Owner | What |
|---|---|---|
| `/opt/imap-semantic-proxy/releases/<version>/` | `imap-proxy-deploy` | One release: the code and its own `venv` |
| `/opt/imap-semantic-proxy/current` | `imap-proxy-deploy` | Link to the running release |
| `/etc/imap-semantic-proxy/config.yaml` | `root:mail-semantic` 640 | Configuration, with the API token |
| `/etc/imap-semantic-proxy/tls/` | `root:mail-semantic` 750 | Link to a copy of Dovecot's certificates: `default.pem`, and `sni/<name>.pem` per `local_name` |
| `/usr/local/sbin/imap-semantic-proxy-cert` | root | Copies the certificates; reloads on renewal |
| `/etc/systemd/system/imap-semantic-proxy.service` | root | The proxy, as `mail-semantic` |
| `/etc/systemd/system/imap-semantic-proxy-cert.{path,timer,service}` | root | Certificate renewal watcher, and a daily copy as a safety net |
| `/etc/dovecot/conf.d/zz-imap-semantic-proxy.conf` | root | Moves Dovecot off 993 (cutover only) |

The proxy runs as the unprivileged `mail-semantic` user, which it shares with
mail-semantic-search. It binds port 993 with `CAP_NET_BIND_SERVICE` only. It serves the
same certificates as Dovecot: the default one, and per server name (SNI) the one of each
`local_name` block that Plesk writes per domain. The keys stay readable by root only, and
a root-run helper copies them for the proxy. Releases come from GitHub Actions through the `imap-proxy-deploy` user. That user
can switch releases and restart the proxy if it is already running, and nothing else.

## 1. Preflight (read-only)

From a checkout on the server:

```bash
git clone https://github.com/CatholicOS/imap-semantic-proxy.git && cd imap-semantic-proxy
sudo deploy/preflight.sh
```

It changes nothing. Check its output for:

- **Python 3.11+** with `venv`.
- **Dovecot version.** The drop-in uses Dovecot 2.4 syntax. On 2.3, change `listen` to
  `address` in it.
- **The default certificate and the `local_name` list.** The proxy serves the same ones.
  Only exact names are supported; the helper skips wildcard `local_name` blocks and says so.
- **`login_trusted_networks`.** If it is already set, merge its value into the drop-in
  (step 4), because the drop-in replaces it.
- **Includes of `conf.d/*.conf`.** `dovecot.conf` must include `/etc/dovecot/conf.d/*.conf`,
  or the drop-in has no effect.
- **Listening ports.** 10143 and 8097 must be free.
- **IPv6.** If the server has a global IPv6 address, the proxy listens on it too
  (`listen.host: "*"`).
- **fail2ban.** The Dovecot jails and their `ignoreip`. Loopback is usually ignored, which
  is why the proxy forwards client addresses.
- **The semantic API's `/health`,** and `/etc/mail-semantic-search/api.token`.

## 2. Install (no downtime)

```bash
sudo deploy/install.sh --deploy-key "ssh-ed25519 AAAA... github-actions@imap-semantic-proxy"
```

install.sh does the following:
- creates the `imap-proxy-deploy` user (and `mail-semantic`, if missing);
- writes `/etc/imap-semantic-proxy/config.yaml`, taking the API token from mail-semantic-search;
- installs the units and the certificate helper, and makes the first copy of the certificates;
- deploys this checkout as the first release and checks the configuration;
- enables the certificate watcher.

It does **not** start the proxy or touch Dovecot. You can run it again safely.

Then, in the GitHub repository (Settings → Secrets and variables → Actions):

| Kind | Name | Value |
|---|---|---|
| variable | `DEPLOY_HOST` | `catholicdigitalcommons.org` |
| secret | `DEPLOY_SSH_KEY` | the private half of `--deploy-key` |
| secret | `DEPLOY_KNOWN_HOSTS` | `ssh-keyscan catholicdigitalcommons.org` |

## 3. Test before the cutover (no downtime)

Run a second, temporary instance on a loopback port, in front of Dovecot's existing
port 143. Dovecot is unchanged and no user traffic goes through it:

```bash
sudo sh -c 'umask 077; sed -e "s/^  host: \"\*\"/  host: \"127.0.0.1\"/" -e "s/^  port: 993/  port: 9993/" \
    -e "s/^  port: 10143 .*/  port: 143/" -e "s/forward_client_ip: true/forward_client_ip: false/" \
    -e "s/^  port: 8097/  port: 8098/" /etc/imap-semantic-proxy/config.yaml \
    > /etc/imap-semantic-proxy/test.yaml'
sudo chown root:mail-semantic /etc/imap-semantic-proxy/test.yaml
sudo chmod 640 /etc/imap-semantic-proxy/test.yaml
sudo systemd-run --unit=imap-semantic-proxy-test --uid=mail-semantic --gid=mail-semantic \
    -p WorkingDirectory=/opt/imap-semantic-proxy/current \
    /opt/imap-semantic-proxy/current/venv/bin/python -m imap_semantic_proxy \
    -c /etc/imap-semantic-proxy/test.yaml

curl -s http://127.0.0.1:8098/health        # {"status": "ok", ...}
# Each domain gets its own certificate:
for name in catholicdigitalcommons.org mail.johnromanodorazio.com mail.bibleget.io; do
    openssl s_client -connect 127.0.0.1:9993 -servername "$name" </dev/null 2>/dev/null |
        openssl x509 -noout -subject
done
openssl s_client -quiet -connect 127.0.0.1:9993 -servername catholicdigitalcommons.org
```

In the `openssl` session, type:

```
a LOGIN user@example.com password
b SELECT INBOX
c UID SEARCH TEXT "~a phrase you know is in some message"
d LOGOUT
```

`c` should answer `* SEARCH <uids>` and `c OK SEARCH completed (semantic)`.
`journalctl -u imap-semantic-proxy-test` shows the session. Then remove the test instance:

```bash
sudo systemctl stop imap-semantic-proxy-test
sudo rm /etc/imap-semantic-proxy/test.yaml
```

## 4. Cutover (IMAPS is down for about a minute)

Pick a quiet time. Open IMAP sessions end when Dovecot restarts, and clients reconnect on
their own.

```bash
# 1. Dovecot: free 993, listen on 127.0.0.1:10143, trust the proxy's client addresses.
#    If the preflight showed a login_trusted_networks value, edit the copy to keep it.
sudo install -m 644 deploy/dovecot/zz-imap-semantic-proxy.conf /etc/dovecot/conf.d/
sudo doveconf -n | sed -n '/^service imap-login {/,/^}/p'   # imaps: port = 0; 10143 listener
sudo doveconf -h login_trusted_networks                     # 127.0.0.1 (and any kept entries)

# 2. Restart Dovecot: 993 is released, 10143 opens.
sudo systemctl restart dovecot
sudo ss -ltnp '( sport = :993 or sport = :10143 )'

# 3. Start the proxy, and start it at boot.
sudo systemctl enable --now imap-semantic-proxy.service
```

Then verify:

- `sudo ss -ltnp '( sport = :993 )'` shows `python` on `0.0.0.0:993`, and on `[::]:993` if
  the server has IPv6.
- `curl -s http://127.0.0.1:8097/health` gives `"status": "ok"`.
- `openssl s_client -connect catholicdigitalcommons.org:993 -servername catholicdigitalcommons.org </dev/null`
  shows the expected certificate and `* OK [CAPABILITY ...`. Repeat with
  `-servername mail.johnromanodorazio.com` and `mail.bibleget.io`: each domain gets its own.
- `journalctl -u imap-semantic-proxy -f` shows JSON lines for connections and searches.
- FairEmail and Thunderbird connect, and a `~` search returns results.
- Dovecot's log shows the clients' addresses (`rip=`), not `127.0.0.1`. Check with
  `sudo grep 'imap-login: Login' /var/log/maillog | tail`.

### Roll back

```bash
sudo systemctl disable --now imap-semantic-proxy.service
sudo rm /etc/dovecot/conf.d/zz-imap-semantic-proxy.conf
sudo systemctl restart dovecot
```

Dovecot serves 993 again exactly as before. The installation from step 2 can stay; it
does nothing while the proxy is stopped.

## 5. Running it

- **Releases.** Push an annotated version tag (`git tag -a v0.2.0 -m ...`, then
  `git push origin v0.2.0`). The Deploy workflow runs CI on the tag, then installs the
  release and restarts the proxy. A restart ends open IMAP sessions, and clients
  reconnect. If the proxy does not come back, the previous release is restored. To roll
  back by hand, run the Deploy workflow with an earlier tag.
- **Certificate renewals.** When Plesk renews a certificate or adds a domain, the watcher
  copies the current set and reloads the proxy without dropping sessions. A daily timer
  does the same, for renewals the watcher cannot see (certificates kept outside Plesk's
  folders; their renewal hook can also run `imap-semantic-proxy-cert --reload`). To check it by
  hand, run `sudo systemctl start imap-semantic-proxy-cert.service` and then
  `journalctl -u imap-semantic-proxy-cert`.
- **Monitoring.** Poll `http://127.0.0.1:8097/health` every 30–60 s and alert on HTTP 503.
  Each poll logs one short Dovecot session. `degraded` means the semantic API is down: mail
  still works, and `~` searches fall back to keyword search. Prometheus can scrape
  `/metrics`. See the README.
- **Plesk updates.** Plesk regenerates Dovecot's main configuration but leaves files in
  `conf.d/` alone. After a Plesk upgrade, check that `doveconf -h login_trusted_networks`
  still shows `127.0.0.1` and that Dovecot is not trying to bind 993. If Dovecot ever
  takes 993 back first, the proxy cannot start and `/health` stops answering.
- **Configuration changes.** Edit `/etc/imap-semantic-proxy/config.yaml`, then run
  `sudo systemctl restart imap-semantic-proxy`. A restart ends open sessions; `reload`
  only reloads the certificate.

## Security notes

- **`login_trusted_networks = 127.0.0.1`** lets connections from loopback tell Dovecot the
  client's address (IMAP `ID x-originating-ip`), and Dovecot treats them as secure. The
  proxy answers clients' own `ID` commands itself, so a remote client cannot pass `x-`
  fields to Dovecot. Any local process on the server can, though, by connecting to
  Dovecot on loopback. That is the same trust Dovecot already gives local connections.
- **The monitoring endpoint** has no authentication and listens on loopback only.
- **The proxy reads its key from a root-made copy.** The service user may read the copy
  but cannot change the source.
