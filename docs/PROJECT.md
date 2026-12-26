# Project record

## Objective

Provide a Rust gateway between agents and MCP servers with a tool allowlist, per-client rate limits, sensitive argument redaction and a per-call audit log, so that an agent cannot call arbitrary tools without limits or traces.

## Scope

- In scope: a synchronous Rust library and a `serve` and `bench` command line. The gateway proxies JSON-RPC over stdio to a child process or an in-process mock, applies the allowlist, rate limit, forbidden pattern check and redaction, and writes one audit line per `tools/call`. It also measures per-call overhead against the mock upstream.
- Out of scope: an async runtime, JSON-RPC batches, multiple clients in one session, authentication of clients, detection of secrets in free text without a forbidden pattern, and inspection of upstream responses. Anything that needs new dependencies or I/O without an accepted decision record is also out of scope.

## Timeline

| Date | Event |
|---|---|
| 2026 | Repository created from the factory utility template. |

## Effort metrics

Values are filled by the factory after measurement.

| Metric | Value |
|---|---|
| Tokens (input / output) | 188890 / 130538 |
| Hours (human) | pending measurement |
| Cost (USD) | 0.7878 |

## Factory run u1410 (measured from API usage)

| Date (UTC) | Phase | Model | Batch | Input | Output | Cache write | Cache read | Cost (USD) |
|---|---|---|---|---|---|---|---|---|
| 2026-12-15 | generation | claude-sonnet-5-5 | yes | 1001 | 119825 | 6037 | 0 | 0.6122 |
| 2026-12-15 | fix-1 | claude-sonnet-5-5 | yes | 12 | 576 | 36597 | 115000 | 0.0818 |
| 2026-12-15 | audit | claude-sonnet-5-5 | yes | 6 | 1162 | 41024 | 37358 | 0.0897 |
| 2026-12-15 | docs | claude-haiku-5-5 | yes | 35513 | 8975 | 0 | 0 | 0.0040 |

Total: $0.7878. Prices: Anthropic list prices. Providers serve the current version of each model id, so the date tells which version answered; versions, launch stages and price sources per line are in the factory's model register (docs/MODELS.md).

### Run summary

| Field | Value |
|---|---|
| Configuration | config-1 |
| Generation model | claude-sonnet-5-5 |
| Generation effort | high |
| Fix rounds | 1 |
| Elapsed (queue to ready) | 232.7 min |

| Round | Gate results |
|---|---|
| 0 | format ok, lint failed |
| 1 | format ok, lint ok, semgrep ok, tests ok, docs ok, secrets ok, audit ok, osv ok |
