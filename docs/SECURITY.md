# Threat model

The gateway protects an MCP server from an agent that may be wrong, manipulated or abusive. It does not protect against a compromised host or a malicious upstream.

## Defended

- Tool allowlist: tools that are not listed are hidden from `tools/list` and rejected on `tools/call`.
- Default deny for methods: only `initialize`, `ping`, `tools/list`, `tools/call` and `notifications/*` are forwarded.
- Rate limiting per client with a token bucket. The number of tracked clients is bounded at 1024 by default.
- Forbidden patterns on every argument key and string. The defaults are `-----begin*private key-----` and `rm -rf /`. Nesting beyond the depth limit (32 by default) is blocked.
- Redaction in the audit log: values of keys containing a sensitive word (`password`, `passwd`, `secret`, `token`, `api_key`, `api-key`, `apikey`, `authorization`, `credential`, `private_key`, `cookie`) are replaced by `[REDACTED]`, and strings matching a forbidden pattern are redacted too. Strings are clipped at 256 characters and argument sets over 16 KiB are replaced by `[TRUNCATED]`.
- Size limits: messages (default 1 MiB), configuration (1 MiB), upstream lines, unrelated upstream messages (256) and the reader channel (64 events) are all bounded. Upstream waits are capped by a timeout (30 s by default).

## Not defended

- Secrets in free text are not detected unless a forbidden pattern matches them.
- Upstream responses are not scanned or redacted. Only the request side is checked.
- The client is not authenticated. The client name is chosen by the operator at start-up.
- If the audit sink fails, calls continue and the failure is counted in `Stats::audit_failures`, not blocked.
- Eviction of the least recently refilled client resets its bucket. This only matters when client names are attacker-controlled, which they are not over stdio.
- Forbidden patterns are case-insensitive substring globs, not a parser. Obfuscated content can evade them.

Test secrets in the repository are obviously fake strings.