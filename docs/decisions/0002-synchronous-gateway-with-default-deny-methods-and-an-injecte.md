# Synchronous gateway with default-deny methods and an injected clock

Status: accepted (generated, pending human review)

## Context

Agents connected straight to MCP servers can call any tool without limits or traces. The gateway needs an allowlist, per-client limits, redaction and an audit trail, over stdio, with deterministic tests and bounded resources. Tokio and serde were available as dependencies.

## Decision

Build a synchronous library on serde_json only. One stdio session serves one client; the upstream child process is read by a thread that feeds a bounded channel, which gives timeouts and backpressure without an async runtime. Only initialize, ping, tools/list, tools/call and notifications/* are forwarded. Every tools/call spends a rate-limit token first, then goes through allowlist and argument scan, and always writes one audit line with redacted arguments. Time comes from an injected Clock trait.

## Consequences

Small dependency surface and deterministic tests. Serving several clients concurrently would need a different front end or an async rewrite. A hung upstream ends in a timeout instead of blocking forever. Audit failures are counted but fail open. Unknown MCP methods such as resources/read are refused until the gateway explicitly supports them.
