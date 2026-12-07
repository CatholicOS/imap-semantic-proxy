# imap-semantic-proxy

An asyncio IMAP proxy that sits transparently in front of Dovecot and intercepts `SEARCH` / `UID SEARCH` commands, routing natural-language queries to a vector embedding search API and returning standard IMAP results — so **any IMAP client** (FairEmail, Gmail app, Thunderbird, Apple Mail, …) gets semantic search without modification.

## Motivation

Semantic (vector) search over email works beautifully at the web-app layer: a Roundcube plugin hooks `imap_search_before`, calls a local embedding API, and returns scored `(folder, uid)` pointers. But native IMAP clients speak RFC 3501 — a fixed protocol with no hook for vector search. This proxy adds that hook at the protocol level.

## How it works

```
IMAP client
    │  port 993 (TLS)
    ▼
imap-semantic-proxy          ← this project
    │  intercepts SEARCH commands with a ~ prefix
    │  all other traffic is forwarded transparently
    ├─► semantic API (127.0.0.1:8095)   → scored (folder, uid) pairs
    └─► Dovecot (127.0.0.1:10143)       → standard IMAP for everything else
```

A query like `~papal encyclicals on work` sent from FairEmail is caught by the proxy, stripped of the `~`, embedded, and searched against the pgvector index. The resulting UIDs are returned as a standard `* SEARCH` response — the client never knows anything unusual happened.

## Semantic trigger

Same convention as the Roundcube plugin: prefix the search query with `~` to invoke semantic search. Everything else passes through to Dovecot unchanged.

```
SEARCH TEXT "~documents about the common good"   → semantic
SEARCH FROM "alice@example.com"                  → Dovecot (unchanged)
```

FairEmail lets you set a default search prefix per account; other clients can type the prefix manually.

## Architecture (planned)

- **`proxy/`** — asyncio TCP/TLS proxy core; connection and session management
- **`imap/`** — IMAP command parser (RFC 3501 SEARCH grammar, literals, pipelining)
- **`semantic/`** — HTTP client for the vector search API; result mapper (folder × uid → IMAP UIDs)
- **`config/`** — YAML config: upstream Dovecot address, semantic API endpoint + token, TLS cert paths

## Milestones

| # | Name | Scope |
|---|------|-------|
| 1 | Transparent proxy | asyncio skeleton; TLS both sides; all traffic forwarded unchanged; tested with FairEmail + Thunderbird |
| 2 | SEARCH interception | Parse SEARCH grammar; detect `~`; call semantic API; map results to UIDs for the selected folder; fall through for non-semantic |
| 3 | Cross-folder search | ESEARCH (RFC 4731) across all folders; virtual result mapping |
| 4 | `XSEMANTICSEARCH` capability | Custom IMAP capability + command for future client-native integration |
| 5 | Production deploy | systemd service; Plesk/Dovecot integration; TLS cert sharing; monitoring |

## Relationship to `mail-semantic-search`

This proxy is a client of the `mail-semantic-search` API — it does not embed or index mail itself. The indexing pipeline, pgvector schema, and embedding services live there.

## Testing

See [docs/testing.md](docs/testing.md) for the automated end-to-end suite and the manual FairEmail/Thunderbird checklist.

## Development setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# Run against a local Dovecot or test IMAP server
cp config/config.example.yaml config/config.yaml
# edit: upstream_host, semantic_api_url, semantic_api_token
python -m imap_semantic_proxy
```

## Monitoring

The proxy serves an HTTP endpoint on `127.0.0.1:8097` (the `monitoring` section of the config). It has no authentication, so keep it on loopback.

- `GET /health` checks Dovecot and the semantic API live, and answers JSON:
  - `ok`: both answer.
  - `degraded`: the semantic API is down. Mail still works, because `~` searches fall back to Dovecot keyword search.
  - `down`, with HTTP 503: Dovecot does not answer.

  ```json
  {"status": "degraded", "upstream": "ok", "semantic_api": "down", "active_connections": 4, "uptime_s": 3600, "version": "0.1.0"}
  ```

  Each check opens and logs out of one IMAP connection, which Dovecot logs as an aborted login.
- `GET /metrics` answers the Prometheus text format, with metrics prefixed `imap_semantic_proxy_`:
  - `connections_active`, `connections_total` and `connections_rejected_total`.
  - `searches_total{path, reason}`. `path` is `semantic`, `fallback` or `passthrough`. For fallbacks, `reason` is `api_error`, `api_timeout`, `upstream_busy`, `no_mailbox`, `lookup_timeout` or `lookup_rejected`.
  - `semantic_api_requests_total{outcome}` and the `semantic_api_latency_seconds` histogram.
  - `bytes_received_total` and `bytes_sent_total`.

  For example:

  ```promql
  sum(rate(imap_semantic_proxy_searches_total{path="semantic"}[5m])) * 60    # semantic searches/min
  sum(rate(imap_semantic_proxy_semantic_api_requests_total{outcome!="ok"}[5m]))
    / sum(rate(imap_semantic_proxy_semantic_api_requests_total[5m]))       # API error rate
  histogram_quantile(0.99, rate(imap_semantic_proxy_semantic_api_latency_seconds_bucket[5m]))
  ```

`log_format: json` writes one JSON object per line. Key events carry structured fields:
- `event`: `connection_opened`, `connection_closed` or `search`.
- `conn`: the connection id.
- `connection_closed` adds `duration_s`, `bytes_in` and `bytes_out`.
- `search` adds `path` and `reason`, and, for semantic searches, `api_ms`, `hits`, `in_mailbox` and `matched`.

Search queries are never logged. Pass-through searches are logged only at `DEBUG`.

## Deployment

`deploy/` holds the tooling: a read-only preflight check, a one-time `install.sh`, `release.sh` for versioned releases with rollback, systemd units (the proxy as an unprivileged user on port 993, serving Dovecot's certificates, one per domain by SNI, and a watcher that reloads them when Plesk renews one or adds a domain), and the Dovecot drop-in that moves Dovecot to `127.0.0.1:10143`. Pushing a `v*` tag deploys through GitHub Actions. [docs/deployment.md](docs/deployment.md) is the runbook, including the cutover and its rollback.

## License

MIT
