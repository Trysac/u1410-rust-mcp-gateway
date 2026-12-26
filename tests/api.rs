//! Tests of the gateway through the public API, from outside the crate.

use std::cell::{Cell, RefCell};
use std::io::{self, Cursor, Write};
use std::rc::Rc;

use proptest::prelude::*;
use serde_json::{Value, json};

// Its own import group: rustfmt sorts imports within a group, and the crate name varies per repository.
use rust_mcp_gateway::{Clock, Config, Error, Gateway, MockUpstream, Upstream, rpc_error, serve};

#[derive(Clone, Default)]
struct SharedBuffer(Rc<RefCell<Vec<u8>>>);

impl Write for SharedBuffer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SharedBuffer {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.borrow()).into_owned()
    }

    fn records(&self) -> Vec<Value> {
        let mut records = Vec::new();
        for line in self.text().lines() {
            records.push(serde_json::from_str(line).expect("audit line is JSON"));
        }
        records
    }
}

#[derive(Clone, Default)]
struct FakeClock(Rc<Cell<u64>>);

impl Clock for FakeClock {
    fn unix_millis(&self) -> u64 {
        1_700_000_000_000 + self.0.get() / 1000
    }

    fn monotonic_micros(&self) -> u64 {
        self.0.get()
    }
}

#[derive(Clone, Default)]
struct TickClock(Rc<Cell<u64>>);

impl Clock for TickClock {
    fn unix_millis(&self) -> u64 {
        1_700_000_000_000
    }

    fn monotonic_micros(&self) -> u64 {
        self.0.set(self.0.get() + 10);
        self.0.get()
    }
}

struct FailingUpstream;

impl Upstream for FailingUpstream {
    fn call(&mut self, _request: &Value) -> Result<Option<Value>, Error> {
        Err(Error::Timeout)
    }
}

struct BrokenWriter;

impl Write for BrokenWriter {
    fn write(&mut self, _data: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("disk full"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Harness {
    gateway: Gateway<MockUpstream>,
    audit: SharedBuffer,
    clock: FakeClock,
}

fn harness(config: Config) -> Harness {
    let audit = SharedBuffer::default();
    let clock = FakeClock::default();
    let gateway = Gateway::new(
        config,
        MockUpstream::new(),
        Box::new(audit.clone()),
        Box::new(clock.clone()),
    );
    Harness {
        gateway,
        audit,
        clock,
    }
}

fn call_line(id: u64, tool: &str, arguments: &Value) -> String {
    let message = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments}
    });
    message.to_string()
}

fn reply(harness: &mut Harness, line: &str) -> Value {
    let text = harness
        .gateway
        .handle_line("agent-1", line)
        .expect("a reply");
    serde_json::from_str(&text).expect("reply is JSON")
}

fn error_code(answer: &Value) -> i64 {
    answer["error"]["code"].as_i64().expect("error code")
}

#[test]
fn tools_list_shows_only_allowed_tools() {
    let mut h = harness(Config::new(["echo", "read_file"]));
    let request = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    let answer = reply(&mut h, request);
    let tools = answer["result"]["tools"].as_array().expect("tools");
    let names: Vec<&str> = tools
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    assert_eq!(names, ["echo", "read_file"]);
    assert_eq!(answer["id"], 1);
}

#[test]
fn tools_call_for_a_tool_that_is_not_allowed_is_rejected() {
    let mut h = harness(Config::new(["echo"]));
    let answer = reply(&mut h, &call_line(2, "delete_all", &json!({})));
    assert_eq!(error_code(&answer), -32001);
    assert_eq!(answer["error"]["message"], "tool not allowed");
    assert_eq!(h.gateway.upstream().tool_calls(), 0);
    assert_eq!(h.gateway.stats().denied, 1);
    let records = h.audit.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["verdict"], "denied_tool");
    assert_eq!(records[0]["tool"], "delete_all");
}

#[test]
fn allowed_tools_call_is_forwarded() {
    let mut h = harness(Config::new(["echo"]));
    let answer = reply(&mut h, &call_line(3, "echo", &json!({"text": "hi"})));
    assert_eq!(answer["result"]["content"][0]["text"], "ok");
    assert_eq!(answer["id"], 3);
    assert_eq!(h.gateway.upstream().tool_calls(), 1);
    assert_eq!(h.gateway.stats().allowed, 1);
    assert_eq!(h.audit.records()[0]["verdict"], "allowed");
}

#[test]
fn calls_over_the_limit_get_an_error_and_are_counted() {
    let config = Config::new(["echo"]).expect_limit(2, 1);
    let mut h = harness(config);
    let line = call_line(1, "echo", &json!({}));
    assert!(reply(&mut h, &line).get("result").is_some());
    assert!(reply(&mut h, &line).get("result").is_some());
    let third = reply(&mut h, &line);
    assert_eq!(error_code(&third), -32002);
    assert_eq!(third["error"]["message"], "rate limit exceeded");
    assert_eq!(h.gateway.stats().rate_limited, 1);
    assert_eq!(h.audit.records()[2]["verdict"], "rate_limited");
    // Another client has its own bucket.
    let other = h.gateway.handle_line("agent-2", &line).expect("reply");
    assert!(other.contains("\"result\""));
    // One second later the bucket has refilled one token.
    h.clock.0.set(1_000_000);
    assert!(reply(&mut h, &line).get("result").is_some());
}

trait ExpectLimit {
    fn expect_limit(self, capacity: u32, refill: u32) -> Config;
}

impl ExpectLimit for Config {
    fn expect_limit(self, capacity: u32, refill: u32) -> Config {
        self.with_rate_limit(capacity, refill).expect("valid limit")
    }
}

#[test]
fn forbidden_patterns_are_blocked() {
    let mut h = harness(Config::new(["echo"]));
    let arguments = json!({"command": "please RM -RF / now"});
    let answer = reply(&mut h, &call_line(4, "echo", &arguments));
    assert_eq!(error_code(&answer), -32004);
    assert_eq!(h.gateway.upstream().tool_calls(), 0);
    assert_eq!(h.gateway.stats().blocked, 1);
    assert_eq!(h.audit.records()[0]["verdict"], "blocked");
}

#[test]
fn private_key_blocks_are_blocked_and_never_logged() {
    let mut h = harness(Config::new(["echo"]));
    let header = format!("-----BEGIN {} KEY-----", "RSA PRIVATE");
    let arguments = json!({"note": header});
    let answer = reply(&mut h, &call_line(5, "echo", &arguments));
    assert_eq!(error_code(&answer), -32004);
    let text = h.audit.text();
    assert!(!text.contains("BEGIN"));
    assert!(text.contains("[REDACTED]"));
}

#[test]
fn custom_forbidden_patterns_use_globs() {
    let config = Config::new(["echo"])
        .with_forbidden(["drop*table"])
        .expect("valid pattern");
    let mut h = harness(config);
    let blocked = json!({"sql": "DROP TABLE users"});
    let answer = reply(&mut h, &call_line(6, "echo", &blocked));
    assert_eq!(error_code(&answer), -32004);
    let fine = json!({"sql": "select 1"});
    assert!(
        reply(&mut h, &call_line(7, "echo", &fine))
            .get("result")
            .is_some()
    );
    let key_blocked = json!({"drop table": 1});
    let answer = reply(&mut h, &call_line(8, "echo", &key_blocked));
    assert_eq!(error_code(&answer), -32004);
}

#[test]
fn sensitive_fields_are_redacted_in_the_audit_log() {
    let mut h = harness(Config::new(["echo"]));
    let arguments = json!({
        "api_key": "not-a-real-key-123",
        "note": "hello",
        "nested": {"Password": "fake-password-000"},
        "list": [{"X-API-Key": "fake-header-value"}]
    });
    let answer = reply(&mut h, &call_line(9, "echo", &arguments));
    assert!(answer.get("result").is_some());
    let text = h.audit.text();
    assert!(!text.contains("not-a-real-key-123"));
    assert!(!text.contains("fake-password-000"));
    assert!(!text.contains("fake-header-value"));
    assert!(text.contains("hello"));
    let arguments = &h.audit.records()[0]["arguments"];
    assert_eq!(arguments["api_key"], "[REDACTED]");
    assert_eq!(arguments["nested"]["Password"], "[REDACTED]");
    assert_eq!(arguments["list"][0]["X-API-Key"], "[REDACTED]");
}

#[test]
fn every_call_writes_one_audit_line_with_the_documented_fields() {
    let mut h = harness(Config::new(["echo"]));
    h.gateway
        .handle_line("agent-7", &call_line(1, "echo", &json!({"a": 1})));
    h.gateway
        .handle_line("agent-7", &call_line(2, "nope", &json!({})));
    let notification = r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"nope"}}"#;
    assert!(h.gateway.handle_line("agent-7", notification).is_none());
    let records = h.audit.records();
    assert_eq!(records.len(), 3);
    assert_eq!(records[0]["time"], "2023-11-14T22:13:20.000Z");
    assert_eq!(records[0]["time_unix_ms"], 1_700_000_000_000_u64);
    assert_eq!(records[0]["client"], "agent-7");
    assert_eq!(records[0]["tool"], "echo");
    assert_eq!(records[0]["verdict"], "allowed");
    assert_eq!(records[0]["duration_us"], 0);
    assert_eq!(records[0]["arguments"], json!({"a": 1}));
    assert_eq!(records[2]["verdict"], "denied_tool");
}

#[test]
fn the_audit_duration_comes_from_the_injected_clock() {
    let audit = SharedBuffer::default();
    let mut gateway = Gateway::new(
        Config::new(["echo"]),
        MockUpstream::new(),
        Box::new(audit.clone()),
        Box::new(TickClock::default()),
    );
    gateway.handle_line("c", &call_line(1, "echo", &json!({})));
    let record = &audit.records()[0];
    assert!(record["duration_us"].as_u64().expect("number") >= 10);
}

#[test]
fn only_known_methods_are_forwarded() {
    let mut h = harness(Config::new(["echo"]));
    let denied = reply(
        &mut h,
        r#"{"jsonrpc":"2.0","id":1,"method":"resources/read"}"#,
    );
    assert_eq!(error_code(&denied), -32601);
    let init = reply(&mut h, r#"{"jsonrpc":"2.0","id":2,"method":"initialize"}"#);
    assert!(init.get("result").is_some());
    let ping = reply(&mut h, r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#);
    assert!(ping.get("result").is_some());
    let note = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    assert!(h.gateway.handle_line("agent-1", note).is_none());
    let silent = r#"{"jsonrpc":"2.0","method":"resources/read"}"#;
    assert!(h.gateway.handle_line("agent-1", silent).is_none());
    assert_eq!(h.gateway.upstream().calls(), 3);
}

#[test]
fn malformed_input_gets_json_rpc_errors() {
    let mut h = harness(Config::new(["echo"]));
    assert_eq!(error_code(&reply(&mut h, "{not json")), -32700);
    assert_eq!(error_code(&reply(&mut h, "[1,2]")), -32600);
    assert_eq!(error_code(&reply(&mut h, r#"{"id":1}"#)), -32600);
    assert_eq!(
        error_code(&reply(&mut h, r#"{"id":{},"method":"ping"}"#)),
        -32600
    );
    let no_name = reply(&mut h, r#"{"id":5,"method":"tools/call","params":{}}"#);
    assert_eq!(error_code(&no_name), -32602);
    assert_eq!(h.gateway.stats().invalid, 1);
    assert_eq!(h.audit.records()[0]["verdict"], "invalid");
    assert_eq!(h.audit.records()[0]["tool"], "");
}

#[test]
fn oversize_messages_are_rejected() {
    let config = Config::new(["echo"])
        .with_max_message_bytes(64)
        .expect("valid");
    let mut h = harness(config);
    let long = call_line(1, "echo", &json!({"text": "x".repeat(200)}));
    assert_eq!(error_code(&reply(&mut h, &long)), -32600);
    assert_eq!(h.gateway.upstream().calls(), 0);
}

#[test]
fn deeply_nested_arguments_are_blocked() {
    let config = Config::new(["echo"]).with_max_depth(8).expect("valid");
    let mut h = harness(config);
    let mut value = json!("leaf");
    for _ in 0..20 {
        value = json!({"a": value});
    }
    let message = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "echo", "arguments": value}
    });
    let answer = h.gateway.handle("agent-1", &message).expect("reply");
    assert_eq!(error_code(&answer), -32004);
    assert_eq!(
        answer["error"]["message"],
        "arguments are nested too deeply"
    );
    let text = h.audit.text();
    assert!(text.contains("[TRUNCATED]"));
}

#[test]
fn upstream_failures_become_json_rpc_errors() {
    let audit = SharedBuffer::default();
    let mut gateway = Gateway::new(
        Config::new(["echo"]),
        FailingUpstream,
        Box::new(audit.clone()),
        Box::new(FakeClock::default()),
    );
    let call = gateway
        .handle_line("c", &call_line(1, "echo", &json!({})))
        .expect("reply");
    assert!(call.contains("-32003"));
    assert!(call.contains("upstream_timeout"));
    let list = gateway
        .handle_line("c", r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
        .expect("reply");
    assert!(list.contains("-32003"));
    let note = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    assert!(gateway.handle_line("c", note).is_none());
    assert_eq!(gateway.stats().upstream_errors, 3);
    assert_eq!(audit.records()[0]["verdict"], "upstream_error");
}

#[test]
fn audit_write_failures_are_counted_but_do_not_break_the_call() {
    let mut gateway = Gateway::new(
        Config::new(["echo"]),
        MockUpstream::new(),
        Box::new(BrokenWriter),
        Box::new(FakeClock::default()),
    );
    let answer = gateway.handle_line("c", &call_line(1, "echo", &json!({})));
    assert!(answer.expect("reply").contains("\"result\""));
    assert_eq!(gateway.stats().audit_failures, 1);
}

#[test]
fn long_strings_and_huge_arguments_are_truncated_in_the_audit_log() {
    let mut h = harness(Config::new(["echo"]));
    let long = json!({"text": "a".repeat(300)});
    reply(&mut h, &call_line(1, "echo", &long));
    assert!(h.audit.text().contains("...[truncated]"));
    let numbers: Vec<u32> = (0..10_000).collect();
    reply(&mut h, &call_line(2, "echo", &json!({"numbers": numbers})));
    assert_eq!(h.audit.records()[1]["arguments"], "[TRUNCATED]");
}

#[test]
fn the_stdio_session_proxies_lines_and_survives_oversize_ones() {
    let config = Config::new(["echo"])
        .with_max_message_bytes(300)
        .expect("valid");
    let mut h = harness(config);
    let mut input = String::new();
    input.push_str(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
    input.push_str("\n\n");
    input.push_str(&"z".repeat(1000));
    input.push('\n');
    input.push_str(&call_line(2, "echo", &json!({})));
    input.push('\n');
    input.push_str(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    input.push('\n');
    let mut output: Vec<u8> = Vec::new();
    serve(
        &mut h.gateway,
        "stdio",
        Cursor::new(input.into_bytes()),
        &mut output,
    )
    .expect("session");
    let text = String::from_utf8(output).expect("utf-8");
    let replies: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).expect("JSON"))
        .collect();
    assert_eq!(replies.len(), 3);
    assert_eq!(
        replies[0]["result"]["tools"]
            .as_array()
            .expect("tools")
            .len(),
        1
    );
    assert_eq!(replies[1]["error"]["message"], "message too large");
    assert_eq!(replies[2]["id"], 2);
}

#[test]
fn rpc_error_builds_the_standard_shape() {
    let error = rpc_error(json!(9), -32000, "boom");
    assert_eq!(error["jsonrpc"], "2.0");
    assert_eq!(error["id"], 9);
    assert_eq!(error["error"]["message"], "boom");
}

proptest! {
    #[test]
    fn arbitrary_lines_never_panic_and_replies_are_json(line in "\\PC*") {
        let mut h = harness(Config::new(["echo"]));
        if let Some(text) = h.gateway.handle_line("agent-1", &line) {
            prop_assert!(serde_json::from_str::<Value>(&text).is_ok());
        }
    }

    #[test]
    fn sensitive_values_never_reach_the_audit_log(secret in "zq[a-z0-9]{12}") {
        let mut h = harness(Config::new(["echo"]));
        let arguments = json!({"password": secret.clone(), "nested": {"token": secret.clone()}});
        let line = call_line(1, "echo", &arguments);
        prop_assert!(h.gateway.handle_line("agent-1", &line).is_some());
        prop_assert!(!h.audit.text().contains(&secret));
    }

    #[test]
    fn one_call_is_always_exactly_one_audit_line(tool in "\\PC{0,20}") {
        let mut h = harness(Config::new(["echo"]));
        h.gateway.handle_line("agent-1", &call_line(1, &tool, &json!({})));
        prop_assert_eq!(h.audit.text().lines().count(), 1);
        prop_assert_eq!(h.audit.records().len(), 1);
    }
}
