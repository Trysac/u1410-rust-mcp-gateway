//! The policy engine between a client and an upstream MCP server.

use std::io::Write;

use serde_json::{Value, json};

use crate::backend::Upstream;
use crate::config::Config;
use crate::error::Error;
use crate::ratelimit::RateLimiter;
use crate::redact::{Scan, redact, scan};
use crate::trail::{AuditRecord, Clock, Verdict};

/// JSON-RPC code: the text is not valid JSON.
pub const ERR_PARSE: i64 = -32700;
/// JSON-RPC code: the message is not a valid request.
pub const ERR_INVALID_REQUEST: i64 = -32600;
/// JSON-RPC code: the method is not forwarded by the gateway.
pub const ERR_METHOD_NOT_FOUND: i64 = -32601;
/// JSON-RPC code: the parameters are invalid.
pub const ERR_INVALID_PARAMS: i64 = -32602;
/// Gateway code: the tool is not on the allowlist.
pub const ERR_TOOL_NOT_ALLOWED: i64 = -32001;
/// Gateway code: the client is over its call limit.
pub const ERR_RATE_LIMITED: i64 = -32002;
/// Gateway code: the upstream failed.
pub const ERR_UPSTREAM: i64 = -32003;
/// Gateway code: the arguments were blocked by policy.
pub const ERR_FORBIDDEN_ARGUMENTS: i64 = -32004;

static NULL: Value = Value::Null;

type Denial = (Verdict, i64, &'static str);

const RATE_LIMITED: Denial = (
    Verdict::RateLimited,
    ERR_RATE_LIMITED,
    "rate limit exceeded",
);
const NOT_ALLOWED: Denial = (
    Verdict::DeniedTool,
    ERR_TOOL_NOT_ALLOWED,
    "tool not allowed",
);
const FORBIDDEN: Denial = (
    Verdict::Blocked,
    ERR_FORBIDDEN_ARGUMENTS,
    "arguments blocked by policy",
);
const TOO_DEEP: Denial = (
    Verdict::Blocked,
    ERR_FORBIDDEN_ARGUMENTS,
    "arguments are nested too deeply",
);

/// Builds a JSON-RPC error response.
#[must_use]
#[allow(clippy::needless_pass_by_value)]
pub fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn upstream_failure(id: Value, error: &Error) -> Value {
    let text = format!("upstream unavailable: {}", error.code());
    rpc_error(id, ERR_UPSTREAM, &text)
}

fn is_allowed(tool: &Value, config: &Config) -> bool {
    tool.get("name")
        .and_then(Value::as_str)
        .is_some_and(|name| config.allows(name))
}

/// Counters of what the gateway decided since it started.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    /// Calls forwarded to the upstream.
    pub allowed: u64,
    /// Calls to tools that are not allowed.
    pub denied: u64,
    /// Calls rejected because the client was over its limit.
    pub rate_limited: u64,
    /// Calls blocked by a forbidden pattern or by nesting depth.
    pub blocked: u64,
    /// Malformed `tools/call` requests.
    pub invalid: u64,
    /// Messages that failed because the upstream failed.
    pub upstream_errors: u64,
    /// Audit lines that could not be written.
    pub audit_failures: u64,
}

/// The gateway: applies the policy to each client message and forwards what is allowed.
///
/// Only `initialize`, `ping`, `tools/list`, `tools/call` and `notifications/*` are forwarded;
/// every other method is refused. `tools/list` answers are filtered to the allowed tools.
/// Each `tools/call` is rate limited, checked against the allowlist, scanned for forbidden
/// patterns, and always leaves one audit line with redacted arguments.
pub struct Gateway<U> {
    config: Config,
    upstream: U,
    limiter: RateLimiter,
    audit: Box<dyn Write>,
    clock: Box<dyn Clock>,
    stats: Stats,
}

impl<U: Upstream> Gateway<U> {
    /// Creates a gateway that writes audit lines to `audit` and reads time from `clock`.
    #[must_use]
    pub fn new(config: Config, upstream: U, audit: Box<dyn Write>, clock: Box<dyn Clock>) -> Self {
        let limiter = RateLimiter::new(config.rate_limit, config.max_clients);
        Self {
            config,
            upstream,
            limiter,
            audit,
            clock,
            stats: Stats::default(),
        }
    }

    /// The decision counters.
    #[must_use]
    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// The policy in force.
    #[must_use]
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The upstream the gateway forwards to.
    #[must_use]
    pub fn upstream(&self) -> &U {
        &self.upstream
    }

    /// Handles one line of JSON from `client` and returns the response line, if any.
    pub fn handle_line(&mut self, client: &str, line: &str) -> Option<String> {
        if line.len() > self.config.max_message_bytes {
            let reply = rpc_error(Value::Null, ERR_INVALID_REQUEST, "message too large");
            return Some(reply.to_string());
        }
        let Ok(message) = serde_json::from_str::<Value>(line) else {
            let reply = rpc_error(Value::Null, ERR_PARSE, "parse error");
            return Some(reply.to_string());
        };
        let reply = self.handle(client, &message)?;
        Some(reply.to_string())
    }

    /// Handles one parsed JSON-RPC message from `client`. Notifications get no response.
    pub fn handle(&mut self, client: &str, message: &Value) -> Option<Value> {
        let Some(object) = message.as_object() else {
            let text = "expected a JSON object; batches are not supported";
            return Some(rpc_error(Value::Null, ERR_INVALID_REQUEST, text));
        };
        let id = object.get("id").cloned();
        if matches!(id, Some(Value::Object(_) | Value::Array(_))) {
            return Some(rpc_error(Value::Null, ERR_INVALID_REQUEST, "invalid id"));
        }
        let Some(method) = object.get("method").and_then(Value::as_str) else {
            let reply = rpc_error(
                id.unwrap_or(Value::Null),
                ERR_INVALID_REQUEST,
                "missing method",
            );
            return Some(reply);
        };
        match method {
            "tools/call" => self.tools_call(client, message, id),
            "tools/list" => self.tools_list(message, id),
            name if matches!(name, "initialize" | "ping") || name.starts_with("notifications/") => {
                self.forward(message, id)
            }
            _ => id.map(|request_id| {
                rpc_error(
                    request_id,
                    ERR_METHOD_NOT_FOUND,
                    "method not allowed by gateway",
                )
            }),
        }
    }

    fn forward(&mut self, message: &Value, id: Option<Value>) -> Option<Value> {
        match self.upstream.call(message) {
            Ok(reply) => reply,
            Err(error) => {
                self.stats.upstream_errors += 1;
                id.map(|request_id| upstream_failure(request_id, &error))
            }
        }
    }

    fn tools_list(&mut self, message: &Value, id: Option<Value>) -> Option<Value> {
        let mut reply = self.forward(message, id)?;
        let config = &self.config;
        let tools = reply
            .pointer_mut("/result/tools")
            .and_then(Value::as_array_mut);
        if let Some(tools) = tools {
            tools.retain(|tool| is_allowed(tool, config));
        }
        Some(reply)
    }

    fn tools_call(&mut self, client: &str, message: &Value, id: Option<Value>) -> Option<Value> {
        let started = self.clock.monotonic_micros();
        let params = message.get("params");
        let tool = params.and_then(|p| p.get("name")).and_then(Value::as_str);
        let arguments = params.and_then(|p| p.get("arguments")).unwrap_or(&NULL);
        let (verdict, response) = if let Some(name) = tool {
            self.dispatch(client, name, message, arguments, id)
        } else {
            self.stats.invalid += 1;
            let text = "params.name must be a string";
            let reply = id.map(|request_id| rpc_error(request_id, ERR_INVALID_PARAMS, text));
            (Verdict::Invalid, reply)
        };
        let duration = self.clock.monotonic_micros().saturating_sub(started);
        self.write_audit(client, tool.unwrap_or(""), verdict, duration, arguments);
        response
    }

    fn dispatch(
        &mut self,
        client: &str,
        tool: &str,
        message: &Value,
        arguments: &Value,
        id: Option<Value>,
    ) -> (Verdict, Option<Value>) {
        if let Some((verdict, code, text)) = self.check(client, tool, arguments) {
            self.count(verdict);
            return (
                verdict,
                id.map(|request_id| rpc_error(request_id, code, text)),
            );
        }
        match self.upstream.call(message) {
            Ok(reply) => {
                self.stats.allowed += 1;
                (Verdict::Allowed, reply)
            }
            Err(error) => {
                self.stats.upstream_errors += 1;
                let reply = id.map(|request_id| upstream_failure(request_id, &error));
                (Verdict::UpstreamError, reply)
            }
        }
    }

    fn check(&mut self, client: &str, tool: &str, arguments: &Value) -> Option<Denial> {
        let now = self.clock.monotonic_micros();
        if !self.limiter.try_acquire(client, now) {
            return Some(RATE_LIMITED);
        }
        if !self.config.allows(tool) {
            return Some(NOT_ALLOWED);
        }
        match scan(arguments, &self.config) {
            Scan::Clean => None,
            Scan::Forbidden => Some(FORBIDDEN),
            Scan::TooDeep => Some(TOO_DEEP),
        }
    }

    fn count(&mut self, verdict: Verdict) {
        match verdict {
            Verdict::DeniedTool => self.stats.denied += 1,
            Verdict::RateLimited => self.stats.rate_limited += 1,
            _ => self.stats.blocked += 1,
        }
    }

    fn write_audit(
        &mut self,
        client: &str,
        tool: &str,
        verdict: Verdict,
        duration_us: u64,
        arguments: &Value,
    ) {
        let record = AuditRecord {
            time_ms: self.clock.unix_millis(),
            client: client.to_owned(),
            tool: tool.to_owned(),
            verdict,
            duration_us,
            arguments: redact(arguments, &self.config),
        };
        let line = record.to_line();
        if writeln!(self.audit, "{line}")
            .and_then(|()| self.audit.flush())
            .is_err()
        {
            self.stats.audit_failures += 1;
        }
    }
}
