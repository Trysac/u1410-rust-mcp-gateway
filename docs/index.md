# rust-mcp-gateway

A Rust gateway between agents and MCP servers: tool allowlist, per-client limits, sensitive
argument redaction and a per-call audit log.

- Source and README: see the repository root.
- Run `cargo run --release -- bench 200000` to measure the overhead on your machine.
- Design notes: [Architecture](ARCHITECTURE.md). Threat model: [Security](SECURITY.md).
