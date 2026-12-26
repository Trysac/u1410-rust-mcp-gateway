# Architecture

`rust_mcp_gateway` is a synchronous library plus a thin binary (`src/main.rs` calls `cli::run`).

| Module | Role |
|---|---|
| `gateway` | Policy engine: method filter, rate limit, allowlist, scan, forward, audit |
| `config` | `Config` builder and strict JSON loader with size limits |
| `pattern` | Case-insensitive glob matching for forbidden content |
| `ratelimit` | Token bucket per client with max-entries eviction |
| `redact` | Depth-limited scan and redaction of arguments (private) |
| `trail` | `Clock`, `Verdict`, `AuditRecord`, RFC 3339 formatting |
| `framing` | Bounded newline framing that never buffers beyond the limit |
| `backend` | `Upstream` trait, `StdioUpstream` (child process) and `MockUpstream` |
| `session` | The stdio loop `serve` |
| `bench` | Overhead measurement against the mock |
| `cli` | The `serve` and `bench` commands used by `src/main.rs` |

## Flow of a `tools/call`

Client line, then `framing`, then `Gateway::handle_line`, then rate limit, allowlist and scan, then `Upstream::call`, then the response line. In every case one audit line with redacted arguments is written.

## Upstream transport

`StdioUpstream` starts a reader thread that pushes lines into a bounded channel of 64 events. Each request waits for the matching reply by `id` for at most the configured timeout. Notifications get no reply. Non-matching messages are counted, and more than 256 of them fail the call.

## Decisions

- Synchronous design: one client per stdio session. A reader thread and a bounded channel give the upstream timeout without an async runtime.
- Only known methods are forwarded (default deny).
- The rate limit is checked before the allowlist, so floods of disallowed calls cannot bypass it.
- All clocks are injected through the `Clock` trait, so tests are deterministic.