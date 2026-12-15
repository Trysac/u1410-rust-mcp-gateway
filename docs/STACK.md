# Stack

## Used

| Tool | Why |
|---|---|
| Rust stable, edition 2024 | `rust-version` 1.88; one toolchain covers build, test, docs and format. |
| Cargo + Cargo.lock | Built-in dependency management; the commands in the README use `--locked`. |
| serde_json | The only runtime dependency. JSON parsing and building of messages and audit lines. |
| proptest | Dev dependency for property-based tests in `tests/`. |
| rustfmt + clippy | Formatter and linter. The crate enables `missing_docs` warnings. |
| cargo test | Integration, property and doc tests. |

## Discarded

| Tool | Why not |
|---|---|
| tokio | Allowed by the specification but not used. A reader thread and a bounded channel cover the upstream timeout. |
| Async runtime in general | One client per stdio session does not need concurrency inside the gateway. |
| Makefile / shell scripts for gates | Not portable to Windows. |