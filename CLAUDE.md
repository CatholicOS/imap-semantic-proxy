# imap-semantic-proxy

## What this is
An asyncio IMAP proxy that sits transparently in front of Dovecot. It intercepts `SEARCH` / `UID SEARCH` commands whose TEXT criterion starts with `~` and routes them to a local vector search API, returning standard IMAP `* SEARCH` responses. All other traffic is forwarded byte-for-byte to Dovecot.

## Architecture
```
IMAP client → port 993 (TLS) → imap-semantic-proxy → Dovecot 127.0.0.1:10143
                                        │
                                        └─► semantic API 127.0.0.1:8095 (~ queries only)
```

## Semantic trigger
`SEARCH TEXT "~papal encyclicals on work"` → semantic
`SEARCH FROM "alice@example.com"` → Dovecot pass-through (unchanged)
Same `~` convention as the companion Roundcube plugin.

## Semantic API (existing service, do not build)
- Base URL: `http://127.0.0.1:8095`
- Auth: `Authorization: Bearer <token>` (token from config)
- Health: `GET /health` → `{"status": "ok"}`
- Search: `POST /search` body `{"mailbox": "john@example.com", "query": "...", "limit": 50}`
- Response: `{"mailbox": "...", "indexed": true, "total": 2, "query_ms": 12, "results": [{"folder": "INBOX", "uid": 1234, "uidvalidity": 1490877441, "msg_date": "...", "has_attachment": false, "score": 0.92}, ...]}` ranked descending; `indexed: false` means the mailbox has no index yet (fall back)
- On timeout or error: fall through to Dovecot transparently with query minus `~`

## Package structure
```
imap_semantic_proxy/
  __main__.py          # entry point: load config, start server
  proxy/
    server.py          # asyncio TLS server: accept, dispatch connections
    connection.py      # per-connection state + bidirectional relay
  imap/
    parser.py          # IMAP command line parser (enough to detect SEARCH + ~ trigger)
    state.py           # session state machine (LOGIN, SELECT, UIDVALIDITY)
    response.py        # synthesise * SEARCH and tagged OK/NO responses
  semantic/
    client.py          # httpx async client for the search API
    mapper.py          # map (folder, uid) results → ascending UID list for selected folder
  config/
    loader.py          # load + validate config.yaml
config/
  config.example.yaml
tests/
  test_parser.py
  test_mapper.py
  test_connection.py   # asyncio integration tests with mock upstream
pyproject.toml
.github/workflows/ci.yml
```

## Code standards
- Python 3.11+
- Type hints on all public functions and class attributes; `from __future__ import annotations`
- asyncio throughout — no threading, no blocking I/O
- `httpx.AsyncClient` for the semantic API (shared instance, reused across connections)
- Docstrings on all public classes and functions (Google style)
- `ruff` for linting and formatting (line length 100)
- `pytest` + `pytest-asyncio` for tests; use `anyio` backend
- No wildcard imports
- Logging via `logging` stdlib, structured where possible; never print to stdout in library code

## Key commands
```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest                    # run tests
ruff check . && ruff format --check .   # lint
python -m imap_semantic_proxy           # run with config/config.yaml
```

## Config shape (config.example.yaml)
```yaml
listen:
  host: "0.0.0.0"
  port: 993
  tls:
    cert: "/etc/letsencrypt/live/example.com/fullchain.pem"
    key:  "/etc/letsencrypt/live/example.com/privkey.pem"

upstream:
  host: "127.0.0.1"
  port: 10143   # Dovecot after moving it off 993

semantic:
  url: "http://127.0.0.1:8095"
  token: "changeme"
  timeout_s: 5.0

proxy:
  connection_timeout_s: 30
  idle_timeout_s: 1800
  max_connections: 500
```

## GitHub workflow
- Branch per issue: `feat/issue-N-short-description`
- Conventional commits: `feat:`, `fix:`, `test:`, `docs:`, `chore:`
- Open a PR for each issue; link it with `Closes #N` in the PR body
- Do not merge — leave PRs open for review

## IMAP protocol notes
- IMAP is line-oriented but supports literals: `{N}` on a line means the next N bytes are the literal
- Commands are tagged: `A001 SEARCH TEXT "~hello"`; responses include the tag in the final `OK`/`NO`/`BAD`
- `UID SEARCH` returns UIDs directly; `SEARCH` returns sequence numbers (1-based position in folder)
- For Milestone 1, only the transparent proxy is needed — no IMAP parsing yet
- For Milestone 2, parse just enough to detect `SEARCH`/`UID SEARCH` with a TEXT criterion containing a `~`-prefixed string; pass everything else through

## Pitfalls
- Never block the event loop: all I/O must be awaited
- IMAP pipelining: a client may send multiple commands before receiving responses; buffer correctly
- On semantic API error/timeout, fall through silently — never surface an IMAP error to the client for a search failure
- TLS on the listen side; plain TCP to Dovecot upstream (loopback, no TLS needed)
- The `* SEARCH` response must list UIDs in ascending numeric order (RFC 3501 requirement)
