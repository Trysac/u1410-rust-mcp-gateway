# Testing

## Running

```sh
cargo test                                                # unit, integration, property and doc tests
```

## What exists

- `tests/api.rs`: integration tests of the gateway through the public API only. They use an in-memory audit buffer, a fake clock, a failing upstream and a broken writer. They cover the tools list filtering, tool denial, rate limiting, forbidden argument blocking, redaction, audit line content and audit write failures, and they use `proptest` for property checks.
- Doc tests: the README is the crate documentation (`#![doc = include_str!("../README.md")]`), so its usage example is compiled and run as a doc test.
- Unit tests may sit next to the modules in `src/`, and `cargo test` runs them as well.

## Conventions

- Integration tests assert observable effects: returned values and returned errors, compared with `assert_eq!` against the `Error` variants.
- Tests are deterministic: no network, no wall clock, no dependence on test order.
- Test secrets in the repository are obviously fake strings.

## Layout

Integration tests live in `tests/`. The README example is checked as a doc test.