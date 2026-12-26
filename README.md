# rust-mcp-gateway

## Problem

Agents connected straight to MCP servers can call any tool without limits or traces. This gateway sits between them. It speaks JSON-RPC over stdio and forwards only what a policy allows: a tool allowlist, a per-client call limit, forbidden argument patterns, redaction of sensitive arguments, and one audit line for every `tools/call`.

## Features

- `tools/list` answers are filtered, so the agent only sees allowed tools. `tools/call` for any other tool is rejected with a JSON-RPC error and never reaches the upstream.
- Per-client token bucket: calls over the limit get a JSON-RPC error and are counted in `Stats`.
- Arguments that match a forbidden pattern (case-insensitive glob) are blocked.
- Sensitive fields (keys containing `password`, `token`, `api_key`, and so on) are redacted in the audit log, and so is any string that matches a forbidden pattern.
- Every `tools/call` writes one audit JSON line: `time`, `client`, `tool`, `verdict`, `duration_us` and the redacted `arguments`.
- Only `initialize`, `ping`, `tools/list`, `tools/call` and `notifications/*` are forwarded. Any other method is refused.
- Bounded limits: message size, nesting depth, tracked clients, audit argument size and the upstream reader channel.
- Synchronous, no async runtime. The only dependency is `serde_json`.

## Installation

Requires Rust 1.88 or newer (edition 2024). To build the command-line tool from a checkout, run `cargo build --release`. To use the library, depend on this crate by path or git and import it as `rust_mcp_gateway`.

## Usage

```rust
use rust_mcp_gateway::{Config, Gateway, MockUpstream, SystemClock};

let config = Config::new(["echo"]);
let clock = Box::new(SystemClock::new());
let mut gateway = Gateway::new(config, MockUpstream::new(), Box::new(std::io::sink()), clock);
let call = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_all","arguments":{}}}"#;
let reply = gateway.handle_line("agent-1", call).unwrap();
assert!(reply.contains("tool not allowed"));
assert_eq!(gateway.stats().denied, 1);
```

For a real server, replace `MockUpstream` with `StdioUpstream::spawn(...)` and call `serve(&mut gateway, "client-name", stdin, stdout)` to run the stdio session.

## Public API

- `Config::new(allowed_tools)` with builders `with_rate_limit`, `with_forbidden`, `with_sensitive_keys`, `with_max_message_bytes`, `with_max_depth`, `with_max_clients` and `with_upstream_timeout`. Each returns `Result<Config, Error>` where the value is validated, except `with_sensitive_keys`.
- `Config::from_json(text)` loads a policy. Only `allowed_tools` is required. Unknown keys are rejected.
- `Gateway::new(config, upstream, audit, clock)`, with `handle_line`, `handle`, `stats`, `config` and `upstream`.
- `Upstream` trait, implemented by `StdioUpstream` (child process, killed on drop) and `MockUpstream` (three tools: `echo`, `read_file`, `delete_all`).
- `serve(gateway, client, reader, writer)` runs the newline-delimited session loop.
- `measure_overhead(iterations)` returns an `Overhead` value.
- `Error` has the variants `Config`, `InputTooLarge`, `Parse`, `Io`, `Upstream` and `Timeout`. Each has a stable `code()`: `config_invalid`, `input_too_large`, `parse_error`, `io_error`, `upstream_error` and `upstream_timeout`. Messages are at most 200 characters.

Limits and defaults: 1 MiB messages and configuration (16 MiB maximum for `max_message_bytes`); nesting depth 32 (1 to 128); 1024 tracked clients (least recently refilled client is evicted); 30 s upstream timeout; rate limit capacity 30 with 10 tokens per second refill; at most 1024 allowed tools, names 1 to 256 bytes; patterns at most 256 bytes; at most 256 unrelated upstream messages while waiting for one answer.

## Command line

```sh
cargo run --release -- serve --config gateway.json --client agent-1 --audit audit.jsonl -- my-mcp-server --stdio
```

The gateway reads the client's messages on its own stdin, writes responses on its stdout, starts the upstream command as a child process and appends audit lines to the `--audit` file (standard error when omitted). The upstream's standard error is inherited. Exit codes: 0 success, 1 runtime failure, 2 usage error.

## Configuration

```json
{
  "allowed_tools": ["echo", "read_file"],
  "rate_limit": {"capacity": 30, "refill_per_second": 10},
  "forbidden_patterns": ["-----begin*private key-----", "rm -rf /"],
  "sensitive_keys": ["password", "token", "api_key"],
  "timeout_ms": 30000,
  "max_message_bytes": 1048576
}
```

Only `allowed_tools` is required. Unknown keys are rejected so a typo cannot silently weaken the policy. An empty allowlist denies every tool. When `forbidden_patterns` or `sensitive_keys` are given, they replace the defaults.

## Decision order for a `tools/call`

1. Rate limit for the client. Every call spends a token, even for tools that are not allowed.
2. Allowlist.
3. Scan of all argument keys and strings for forbidden patterns and excessive nesting.
4. Forward to the upstream. A failure becomes a JSON-RPC error with code -32003.

Error codes: -32001 tool not allowed, -32002 rate limit exceeded, -32003 upstream failure, -32004 arguments blocked by policy. Standard JSON-RPC codes cover parse errors (-32700), invalid requests (-32600), unknown methods (-32601) and invalid parameters (-32602).

## Audit log

One JSON object per line, for example:

```json
{"time":"2023-11-14T22:13:20.000Z","time_unix_ms":1700000000000,"client":"agent-1","tool":"echo","verdict":"allowed","duration_us":12,"arguments":{"api_key":"[REDACTED]","text":"hello"}}
```

Verdicts: `allowed`, `denied_tool`, `rate_limited`, `blocked`, `invalid`, `upstream_error`. Strings longer than 256 characters are clipped. Argument sets whose JSON exceeds 16 KiB are replaced by `[TRUNCATED]`.

## Overhead

The overhead per call is measured against the in-process mock upstream, so only the gateway's own cost is counted: policy checks, redaction, audit line and JSON handling, with no process or network in the way. `measure_overhead` times the same allowed `tools/call` request twice. The first run is parse, mock upstream and serialize with no policy. The second run goes through the gateway with the audit line sent to a sink. It reports nanoseconds per call for both and their difference.

This README does not print a number, because the figure depends on the machine. Run the measurement yourself:

```sh
cargo run --release -- bench 200000
```

It prints one JSON line with `iterations`, `direct_ns_per_call`, `gateway_ns_per_call` and `overhead_ns_per_call`. Using a real upstream process adds its round trip on top of these figures.

## How to verify

```sh
cargo fetch --locked
cargo test                                                      # unit, integration and doc tests
cargo run --release -- bench 200000                             # overhead on your machine
```

Tests use no network and no live model. The upstream is the in-process mock or in-memory pipes, and the clock is injected.

## Limitations

- JSON-RPC batches are rejected. MCP over stdio does not use them.
- A single client per session. The client name comes from the transport (`--client`), never from the message.
- Upstream responses are not scanned or redacted. Only requests are checked.
- If the audit sink fails, the call still proceeds and `Stats::audit_failures` counts the loss.
- Redaction is key-based and pattern-based. A secret in a free-text value is only caught when it matches a forbidden pattern.

See [docs/SECURITY.md](docs/SECURITY.md) for the threat model.

## License

MIT.