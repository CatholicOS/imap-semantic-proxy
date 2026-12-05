# Testing imap-semantic-proxy

There are two layers of testing:

1. **Automated tests** (`pytest`) run real IMAP sessions through the proxy to an in-process fake
   Dovecot. They run in CI on every push.
2. **Manual client tests** with FairEmail and Thunderbird against a real Dovecot. These gate the
   merge of each milestone.

## Automated tests

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

| File | What it covers |
|------|----------------|
| `tests/fake_imap.py` | Fake Dovecot: LOGIN, AUTHENTICATE PLAIN (with and without SASL-IR), LIST, SELECT/EXAMINE, FETCH with literal bodies, SEARCH, STORE, EXPUNGE, APPEND with synchronizing and `LITERAL+` literals, IDLE, LOGOUT. It records every command it receives. |
| `tests/imap_client.py` | Raw test client that records every byte it receives |
| `tests/test_integration.py` | End-to-end sessions through the TLS proxy (see below) |
| `tests/test_connection.py` | Proxy core: forwarding, teardown, idle timeout, connection limit |
| `tests/test_tls.py` | TLS termination, certificate reload, STARTTLS, upstream TLS, capability rewriting |

`test_integration.py` checks the Milestone 1 acceptance criteria automatically:

- **Transparency.** Scripted sessions shaped like Thunderbird and FairEmail run once directly
  against the fake server and once through the proxy. The client must receive byte-identical
  transcripts. The sessions cover login, folder list, fetch, APPEND to INBOX, IDLE, flag
  changes, expunge and pipelined commands. Sending through SMTP and the copy saved to *Sent*
  are checked by hand (see below).
- **No message corruption.** A 5 MiB binary message goes up with APPEND and back down with
  FETCH. Its contents include literal-looking `{12}\r\n` text.
- **Robustness.** The session keeps working after the server refuses a synchronizing literal
  (`NO [TOOBIG]`), and 40 sessions run concurrently.
- **Latency.** The median NOOP round trip through the proxy must be within 10 ms of the direct
  connection.

## Manual client test (gates Milestone 1)

### Test account setup

Use a dedicated mailbox on the Dovecot instance, never a production mailbox.

1. Create a test mail user in Plesk (for example `proxytest@example.com`) with a known password.
2. Seed it with some mail. Send a few messages to it, including one with a large attachment
   (> 5 MB) and one with non-ASCII text in the subject and body. Create at least one subfolder.
3. Run Dovecot on its usual port alongside the proxy, so you can compare with and without the
   proxy without moving Dovecot:

   ```yaml
   # config/config.yaml
   listen:
     host: "0.0.0.0"
     port: 9993            # test port; production uses 993
     tls:
       cert: "/etc/letsencrypt/live/example.com/fullchain.pem"
       key:  "/etc/letsencrypt/live/example.com/privkey.pem"
   upstream:
     host: "127.0.0.1"
     port: 143             # Dovecot's plain listener on loopback
   semantic:
     enabled: false        # Milestone 1: pure transparent proxy
   log_level: "DEBUG"
   ```

4. Start the proxy with `python -m imap_semantic_proxy -c config/config.yaml`. Open the test
   port in the firewall for your client's IP only.
5. Check TLS and the greeting from a shell:

   ```bash
   openssl s_client -connect mail.example.com:9993 -quiet
   a1 CAPABILITY
   a2 LOGIN proxytest@example.com <password>
   a3 SELECT INBOX
   a4 LOGOUT
   ```

   Expected: a Dovecot greeting, no `STARTTLS` and no `COMPRESS=DEFLATE` in the capability list,
   and every command answered `OK`.

### FairEmail (Android)

Add the account by hand: *Settings → Manual setup → Accounts → +*. Set the IMAP server to
`mail.example.com`, port `9993`, encryption SSL/TLS, and use the test user's credentials. Then
check each item:

- [ ] **Login**: the account connects and shows no errors in *Settings → Accounts*
- [ ] **Folder list**: all folders appear, including the subfolder
- [ ] **Message fetch**: the inbox syncs; open a few messages, including the large attachment
      and the non-ASCII one, and confirm they render correctly
- [ ] **Send**: send a message through the normal SMTP account. The copy appended to *Sent*
      appears and opens correctly.
- [ ] **Flags**: mark read/unread and star/unstar; the change shows up in Roundcube
- [ ] **Delete/move**: move a message to another folder, delete one, and empty the trash
- [ ] **Push (IDLE)**: send a message to the test account; it arrives without a manual sync
- [ ] **Search**: a server search for a word in a known message finds it
- [ ] **Reconnect**: switch network (Wi-Fi ↔ mobile); the account reconnects without errors
- [ ] *Settings → Miscellaneous → Debug log* shows no protocol errors

### Thunderbird (desktop)

*Account Settings → Account Actions → Add Mail Account*, then *Configure manually*: IMAP,
`mail.example.com`, port `9993`, SSL/TLS, *Normal password*. Then check each item:

- [ ] **Login**: no certificate warning, no password re-prompt
- [ ] **Folder list**: all folders appear; subscribe/unsubscribe works
- [ ] **Message fetch**: download the folders for offline use (*File → Offline → Download/Sync
      Now*); open the large and the non-ASCII messages
- [ ] **Send**: send a message; the copy saved to *Sent* opens correctly
- [ ] **Flags, move, delete, compact**: all work and show up in Roundcube
- [ ] **IDLE**: new mail appears without polling
- [ ] **Search**: *Search messages* with "Run search on server" finds a known message
- [ ] The error console (Ctrl+Shift+J) shows no IMAP errors. With
      `MOZ_LOG=IMAP:5,timestamp MOZ_LOG_FILE=/tmp/imap.log`, compare the log against a session
      sent directly to Dovecot.

### Integrity and performance

- [ ] **No corruption**: save the large attachment from both clients and compare its checksum
      with the original (`sha256sum`)
- [ ] **No latency regression**: in each client, time opening a large folder and a large
      message with and without the proxy (Dovecot directly on 993 vs. the proxy on 9993). The
      difference should not be noticeable.
- [ ] **Proxy log**: there are no `ERROR` lines, and every `conn=N closed` line matches an
      `accepted` line
- [ ] **Certificate reload**: `kill -HUP <pid>` logs `TLS certificate reloaded` and leaves
      connected clients unaffected

Record the results (client versions, date, pass or fail for each item) as a comment on the
Milestone 1 tracking issue.

## Manual semantic search test (Milestone 2)

Run the Milestone 1 setup with `semantic.enabled: true` and the real `semantic.url` and
`semantic.token`. Make sure the test mailbox has been indexed by `mail-semantic-search`.

- [ ] **FairEmail**: search the inbox on the server for `~documents about the common good`
      (or set `~` as the account's default search prefix). The results are messages about the
      topic, not keyword matches. The proxy log shows
      `semantic UID SEARCH in INBOX: N hits, M in mailbox`.
- [ ] **Thunderbird**: run *Search messages* with "Run search on server" and the query
      `~papal encyclicals on work`
- [ ] **Keyword searches** without `~` behave exactly as before
- [ ] **Fallback**: stop the semantic API (or set a wrong token) and repeat a `~` search. The
      client gets keyword results for the query without `~`, the proxy logs
      `semantic search failed, using Dovecot`, and the client shows no error.
- [ ] **Other folders**: a `~` search in a subfolder returns only messages from that folder
