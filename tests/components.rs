//! Tests of the building blocks: patterns, limiter, config, audit, framing, stdio upstream, CLI.

use std::io::{self, BufRead, BufReader, Cursor, PipeReader, PipeWriter, Write};
use std::thread;
use std::time::Duration;

use proptest::prelude::*;
use serde_json::{Value, json};

// Its own import group: rustfmt sorts imports within a group, and the crate name varies per repository.
use rust_mcp_gateway::config::MAX_CONFIG_BYTES;
use rust_mcp_gateway::{
    AuditRecord, Clock, Config, Error, Line, MockUpstream, Pattern, RateLimit, RateLimiter,
    StdioUpstream, SystemClock, Upstream, Verdict, cli, measure_overhead, read_bounded_line,
    rfc3339,
};

// ---- Pattern ----

#[test]
fn patterns_match_substrings_and_globs_ignoring_case() {
    let plain = Pattern::new("rm -rf /").expect("valid");
    assert!(plain.is_match("sudo RM -RF /home"));
    assert!(!plain.is_match("rm -r /"));
    let glob = Pattern::new("-----begin*private key-----").expect("valid");
    assert!(glob.is_match("x -----BEGIN RSA PRIVATE KEY----- y"));
    assert!(!glob.is_match("-----BEGIN PUBLIC KEY-----"));
    let ordered = Pattern::new("a*b*c").expect("valid");
    assert!(ordered.is_match("xxaxxbxxcxx"));
    assert!(!ordered.is_match("cba"));
}

#[test]
fn patterns_reject_empty_and_oversize_globs() {
    assert_eq!(
        Pattern::new("").expect_err("empty").code(),
        "config_invalid"
    );
    assert!(Pattern::new("***").is_err());
    assert!(Pattern::new(&"a".repeat(300)).is_err());
}

proptest! {
    #[test]
    fn a_literal_pattern_matches_text_that_contains_it(
        prefix in "[a-z ]{0,10}",
        literal in "[a-z0-9]{1,10}",
        suffix in "[a-z ]{0,10}",
    ) {
        let pattern = Pattern::new(&literal).expect("valid");
        let text = format!("{prefix}{literal}{suffix}");
        prop_assert!(pattern.is_match(&text));
    }
}

// ---- RateLimiter ----

#[test]
fn the_token_bucket_spends_and_refills() {
    let limit = RateLimit {
        capacity: 2,
        refill_per_second: 1,
    };
    let mut limiter = RateLimiter::new(limit, 10);
    assert!(limiter.try_acquire("a", 0));
    assert!(limiter.try_acquire("a", 0));
    assert!(!limiter.try_acquire("a", 0));
    assert!(!limiter.try_acquire("a", 500_000));
    assert!(limiter.try_acquire("a", 1_000_000));
    assert!(!limiter.try_acquire("a", 1_000_000));
    // A long pause never banks more than the capacity.
    assert!(limiter.try_acquire("a", 100_000_000));
    assert!(limiter.try_acquire("a", 100_000_000));
    assert!(!limiter.try_acquire("a", 100_000_000));
}

#[test]
fn the_bucket_without_refill_never_recovers_and_time_going_back_is_safe() {
    let limit = RateLimit {
        capacity: 1,
        refill_per_second: 0,
    };
    let mut limiter = RateLimiter::new(limit, 10);
    assert!(limiter.try_acquire("a", 5_000_000));
    assert!(!limiter.try_acquire("a", 9_000_000_000));
    assert!(!limiter.try_acquire("a", 1));
}

#[test]
fn the_limiter_evicts_the_oldest_client_when_full() {
    let limit = RateLimit {
        capacity: 1,
        refill_per_second: 1,
    };
    let mut limiter = RateLimiter::new(limit, 2);
    assert!(limiter.try_acquire("a", 10));
    assert!(limiter.try_acquire("b", 20));
    assert!(limiter.try_acquire("c", 30));
    assert_eq!(limiter.tracked_clients(), 2);
    let zero = RateLimiter::new(limit, 0);
    assert_eq!(zero.tracked_clients(), 0);
}

proptest! {
    #[test]
    fn a_burst_at_one_instant_never_exceeds_the_capacity(capacity in 1_u32..20, calls in 1_usize..60) {
        let limit = RateLimit { capacity, refill_per_second: 5 };
        let mut limiter = RateLimiter::new(limit, 4);
        let mut granted = 0_u32;
        for _ in 0..calls {
            if limiter.try_acquire("c", 1_000) {
                granted += 1;
            }
        }
        prop_assert!(granted <= capacity);
        prop_assert_eq!(usize::try_from(granted).expect("fits"), calls.min(usize::try_from(capacity).expect("fits")));
    }
}

// ---- Config ----

#[test]
fn the_default_policy_allows_only_listed_tools() {
    let config = Config::new(["a", "b"]);
    assert!(config.allows("a"));
    assert!(!config.allows("c"));
    assert_eq!(config.upstream_timeout(), Duration::from_secs(30));
    assert_eq!(config.max_message_bytes(), MAX_CONFIG_BYTES);
}

#[test]
fn builders_reject_out_of_range_values() {
    let base = || Config::new(["a"]);
    assert!(base().with_rate_limit(0, 1).is_err());
    assert!(base().with_max_message_bytes(0).is_err());
    assert!(base().with_max_message_bytes(17 << 20).is_err());
    assert!(base().with_max_depth(0).is_err());
    assert!(base().with_max_depth(129).is_err());
    assert!(base().with_max_clients(0).is_err());
    assert!(base().with_upstream_timeout(Duration::ZERO).is_err());
    assert!(base().with_forbidden(["***"]).is_err());
    assert!(base().with_max_clients(5).is_ok());
    assert!(base().with_max_depth(5).is_ok());
    assert!(base().with_upstream_timeout(Duration::from_secs(1)).is_ok());
    let keys = base().with_sensitive_keys(["Pin"]);
    assert!(keys.allows("a"));
}

#[test]
fn configuration_loads_from_json() {
    let text = r#"{
        "allowed_tools": ["echo", "read_file"],
        "rate_limit": {"capacity": 5, "refill_per_second": 2},
        "forbidden_patterns": ["drop*table"],
        "sensitive_keys": ["pin"],
        "timeout_ms": 1500,
        "max_message_bytes": 4096
    }"#;
    let config = Config::from_json(text).expect("valid configuration");
    assert!(config.allows("echo"));
    assert!(!config.allows("delete_all"));
    assert_eq!(config.upstream_timeout(), Duration::from_millis(1500));
    assert_eq!(config.max_message_bytes(), 4096);
    let minimal = Config::from_json(r#"{"allowed_tools": []}"#).expect("valid");
    assert!(!minimal.allows("echo"));
}

#[test]
fn configuration_errors_are_typed() {
    let bad = [
        ("{not json", "parse_error"),
        ("[]", "config_invalid"),
        ("{}", "config_invalid"),
        (r#"{"allowed_tools": "echo"}"#, "config_invalid"),
        (r#"{"allowed_tools": [1]}"#, "config_invalid"),
        (r#"{"allowed_tools": [""]}"#, "config_invalid"),
        (r#"{"allowed_tools": [], "typo": 1}"#, "config_invalid"),
        (
            r#"{"allowed_tools": [], "rate_limit": 3}"#,
            "config_invalid",
        ),
        (
            r#"{"allowed_tools": [], "rate_limit": {"capacity": 0, "refill_per_second": 1}}"#,
            "config_invalid",
        ),
        (
            r#"{"allowed_tools": [], "rate_limit": {"capacity": 1}}"#,
            "config_invalid",
        ),
        (
            r#"{"allowed_tools": [], "timeout_ms": 0}"#,
            "config_invalid",
        ),
        (
            r#"{"allowed_tools": [], "timeout_ms": -1}"#,
            "config_invalid",
        ),
        (
            r#"{"allowed_tools": [], "max_message_bytes": 0}"#,
            "config_invalid",
        ),
        (
            r#"{"allowed_tools": [], "forbidden_patterns": ["*"]}"#,
            "config_invalid",
        ),
    ];
    for (text, code) in bad {
        let error = Config::from_json(text).expect_err(text);
        assert_eq!(error.code(), code, "input {text}");
    }
    let huge = " ".repeat(MAX_CONFIG_BYTES + 1);
    assert_eq!(
        Config::from_json(&huge).expect_err("huge").code(),
        "input_too_large"
    );
    let many: Vec<String> = (0..1025).map(|number| format!("tool{number}")).collect();
    let text = json!({"allowed_tools": many}).to_string();
    assert_eq!(
        Config::from_json(&text).expect_err("many").code(),
        "input_too_large"
    );
    let long_name = json!({"allowed_tools": ["x".repeat(300)]}).to_string();
    assert!(Config::from_json(&long_name).is_err());
}

#[test]
fn error_messages_are_short_and_codes_are_stable() {
    let long_key = "k".repeat(500);
    let text = format!("{{\"allowed_tools\": [], \"{long_key}\": 1}}");
    let error = Config::from_json(&text).expect_err("unknown key");
    assert!(error.message().chars().count() <= 200);
    assert!(error.to_string().starts_with("config_invalid: "));
    let codes = [
        (Error::Config(String::new()), "config_invalid"),
        (Error::InputTooLarge(String::new()), "input_too_large"),
        (Error::Parse(String::new()), "parse_error"),
        (Error::Io(String::new()), "io_error"),
        (Error::Upstream(String::new()), "upstream_error"),
        (Error::Timeout, "upstream_timeout"),
    ];
    for (error, code) in codes {
        assert_eq!(error.code(), code);
    }
    assert_eq!(Error::Timeout.message(), "upstream did not answer in time");
    let io_error = Error::from(io::Error::other("x"));
    assert_eq!(io_error.code(), "io_error");
}

// ---- Audit trail ----

#[test]
fn timestamps_follow_rfc_3339() {
    assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000Z");
    assert_eq!(rfc3339(1_700_000_000_000), "2023-11-14T22:13:20.000Z");
    assert_eq!(rfc3339(951_782_400_000), "2000-02-29T00:00:00.000Z");
    assert_eq!(rfc3339(1_709_251_199_999), "2024-02-29T23:59:59.999Z");
    assert_eq!(rfc3339(1_709_251_200_000), "2024-03-01T00:00:00.000Z");
}

proptest! {
    #[test]
    fn timestamps_always_have_the_same_shape(millis in 0_u64..4_000_000_000_000) {
        let text = rfc3339(millis);
        prop_assert_eq!(text.len(), 24);
        prop_assert!(text.ends_with('Z'));
        prop_assert_eq!(&text[4..5], "-");
        prop_assert_eq!(&text[10..11], "T");
    }
}

#[test]
fn verdicts_have_stable_names() {
    let names = [
        (Verdict::Allowed, "allowed"),
        (Verdict::DeniedTool, "denied_tool"),
        (Verdict::RateLimited, "rate_limited"),
        (Verdict::Blocked, "blocked"),
        (Verdict::Invalid, "invalid"),
        (Verdict::UpstreamError, "upstream_error"),
    ];
    for (verdict, name) in names {
        assert_eq!(verdict.as_str(), name);
    }
}

#[test]
fn audit_records_are_single_json_lines() {
    let record = AuditRecord {
        time_ms: 1_700_000_000_000,
        client: "agent\nwith newline".to_owned(),
        tool: "echo".to_owned(),
        verdict: Verdict::Allowed,
        duration_us: 42,
        arguments: json!({"a": "line\nbreak"}),
    };
    let line = record.to_line();
    assert!(!line.contains('\n'));
    let parsed: Value = serde_json::from_str(&line).expect("JSON");
    assert_eq!(parsed["duration_us"], 42);
    assert_eq!(parsed["time"], "2023-11-14T22:13:20.000Z");
    let big = AuditRecord {
        arguments: json!({"numbers": vec![1_u32; 10_000]}),
        ..record
    };
    let parsed: Value = serde_json::from_str(&big.to_line()).expect("JSON");
    assert_eq!(parsed["arguments"], "[TRUNCATED]");
}

#[test]
fn the_system_clock_moves_forward() {
    let clock = SystemClock::new();
    let first = clock.monotonic_micros();
    let second = clock.monotonic_micros();
    assert!(second >= first);
    assert!(clock.unix_millis() > 1_600_000_000_000);
    assert!(SystemClock::default().unix_millis() > 0);
}

// ---- Framing ----

#[test]
fn lines_are_read_up_to_the_limit() {
    let mut input = Cursor::new(b"abc\r\ndef\nlast".to_vec());
    assert_eq!(
        read_bounded_line(&mut input, 10).expect("read"),
        Line::Text("abc".to_owned())
    );
    assert_eq!(
        read_bounded_line(&mut input, 10).expect("read"),
        Line::Text("def".to_owned())
    );
    assert_eq!(
        read_bounded_line(&mut input, 10).expect("read"),
        Line::Text("last".to_owned())
    );
    assert_eq!(read_bounded_line(&mut input, 10).expect("read"), Line::Eof);
}

#[test]
fn overlong_lines_are_skipped_without_buffering_them() {
    let mut data = b"abcdefgh\nxy\nabcd\n".to_vec();
    data.extend_from_slice(&vec![b'q'; 20_000]);
    data.extend_from_slice(b"\nok\n");
    let mut input = Cursor::new(data);
    assert_eq!(
        read_bounded_line(&mut input, 4).expect("read"),
        Line::TooLong
    );
    assert_eq!(
        read_bounded_line(&mut input, 4).expect("read"),
        Line::Text("xy".to_owned())
    );
    assert_eq!(
        read_bounded_line(&mut input, 4).expect("read"),
        Line::Text("abcd".to_owned())
    );
    assert_eq!(
        read_bounded_line(&mut input, 4).expect("read"),
        Line::TooLong
    );
    assert_eq!(
        read_bounded_line(&mut input, 4).expect("read"),
        Line::Text("ok".to_owned())
    );
    let mut unterminated = Cursor::new(b"abcdefgh".to_vec());
    assert_eq!(
        read_bounded_line(&mut unterminated, 4).expect("read"),
        Line::TooLong
    );
    assert_eq!(
        read_bounded_line(&mut unterminated, 4).expect("read"),
        Line::Eof
    );
}

struct FailingReader;

impl io::Read for FailingReader {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("broken pipe"))
    }
}

#[test]
fn reader_failures_become_io_errors() {
    let mut reader = BufReader::new(FailingReader);
    let error = read_bounded_line(&mut reader, 10).expect_err("io");
    assert_eq!(error.code(), "io_error");
}

proptest! {
    #[test]
    fn text_lines_never_exceed_the_limit(data in proptest::collection::vec(any::<u8>(), 0..300), limit in 1_usize..40) {
        let mut input = Cursor::new(data);
        loop {
            match read_bounded_line(&mut input, limit).expect("in-memory read") {
                Line::Eof => break,
                Line::Text(text) => prop_assert!(text.len() <= limit * 3),
                Line::TooLong => {}
            }
        }
    }
}

// ---- Stdio upstream ----

fn connect(timeout: Duration, max_line: usize) -> (StdioUpstream, PipeReader, PipeWriter) {
    let (server_input, client_writer) = io::pipe().expect("pipe");
    let (client_reader, server_output) = io::pipe().expect("pipe");
    let upstream = StdioUpstream::from_streams(client_reader, client_writer, timeout, max_line);
    (upstream, server_input, server_output)
}

fn answer_requests(input: PipeReader, mut output: PipeWriter) {
    thread::spawn(move || {
        for line in BufReader::new(input).lines() {
            let Ok(text) = line else { return };
            let Ok(request) = serde_json::from_str::<Value>(&text) else {
                return;
            };
            if request.get("id").is_none() {
                continue;
            }
            let noise = json!({"jsonrpc": "2.0", "method": "notifications/message"});
            let stale = json!({"jsonrpc": "2.0", "id": 99, "result": {}});
            let answer =
                json!({"jsonrpc": "2.0", "id": request["id"].clone(), "result": {"ok": true}});
            for message in [noise, stale, answer] {
                if writeln!(output, "{message}").is_err() {
                    return;
                }
            }
        }
    });
}

#[test]
fn the_stdio_upstream_matches_answers_by_id() {
    let (mut upstream, server_input, server_output) = connect(Duration::from_secs(5), 1 << 16);
    answer_requests(server_input, server_output);
    let request = json!({"jsonrpc": "2.0", "id": 7, "method": "ping"});
    let answer = upstream.call(&request).expect("answer").expect("some");
    assert_eq!(answer["id"], 7);
    assert_eq!(answer["result"]["ok"], true);
    let notification = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
    assert_eq!(upstream.call(&notification).expect("sent"), None);
    let again = json!({"jsonrpc": "2.0", "id": "s-1", "method": "ping"});
    let answer = upstream.call(&again).expect("answer").expect("some");
    assert_eq!(answer["id"], "s-1");
}

#[test]
fn a_silent_upstream_times_out() {
    let (mut upstream, _server_input, _server_output) = connect(Duration::from_millis(50), 1 << 16);
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
    let error = upstream.call(&request).expect_err("timeout");
    assert_eq!(error, Error::Timeout);
}

#[test]
fn a_closed_upstream_is_reported() {
    let (mut upstream, _server_input, server_output) = connect(Duration::from_secs(5), 1 << 16);
    drop(server_output);
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
    let error = upstream.call(&request).expect_err("closed");
    assert_eq!(error.code(), "upstream_error");
}

#[test]
fn an_oversize_upstream_line_is_rejected() {
    let (mut upstream, _server_input, mut server_output) = connect(Duration::from_secs(5), 64);
    let long = format!("{}\n", "x".repeat(200));
    server_output.write_all(long.as_bytes()).expect("write");
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
    let error = upstream.call(&request).expect_err("too large");
    assert_eq!(error.code(), "input_too_large");
}

#[test]
fn a_flood_of_unrelated_messages_is_cut_off() {
    let (mut upstream, _server_input, server_output) = connect(Duration::from_secs(5), 1 << 16);
    let line = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/ping\"}\n";
    let flood = line.repeat(300);
    thread::spawn(move || {
        let mut server_output = server_output;
        let _ = server_output.write_all(flood.as_bytes());
    });
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
    let error = upstream.call(&request).expect_err("flood");
    assert_eq!(error.code(), "upstream_error");
}

#[test]
fn a_missing_program_is_an_io_error() {
    let program = "definitely-not-a-real-program-xyz";
    let result = StdioUpstream::spawn(program, &[], Duration::from_secs(1), 1024);
    assert_eq!(result.err().map(|error| error.code()), Some("io_error"));
}

#[cfg(unix)]
#[test]
fn a_real_child_process_receives_notifications() {
    let mut upstream =
        StdioUpstream::spawn("cat", &[], Duration::from_secs(1), 1024).expect("cat starts");
    let notification = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
    assert_eq!(upstream.call(&notification).expect("sent"), None);
}

// ---- MockUpstream ----

#[test]
fn the_mock_answers_by_method() {
    let mut mock = MockUpstream::new();
    let list = mock
        .call(&json!({"id": 1, "method": "tools/list"}))
        .expect("ok")
        .expect("some");
    assert_eq!(list["result"]["tools"].as_array().expect("tools").len(), 3);
    let call = mock
        .call(&json!({"id": 2, "method": "tools/call"}))
        .expect("ok")
        .expect("some");
    assert_eq!(call["result"]["content"][0]["text"], "ok");
    let other = mock
        .call(&json!({"id": 3, "method": "ping"}))
        .expect("ok")
        .expect("some");
    assert_eq!(other["result"], json!({}));
    assert_eq!(mock.call(&json!({"method": "ping"})).expect("ok"), None);
    assert_eq!(mock.calls(), 4);
    assert_eq!(mock.tool_calls(), 1);
}

// ---- Overhead ----

#[test]
fn the_overhead_measurement_reports_per_call_times() {
    let result = measure_overhead(50).expect("measurement");
    assert_eq!(result.iterations, 50);
    assert!(result.gateway_ns_per_call > 0);
    assert_eq!(
        result.overhead_ns_per_call,
        result
            .gateway_ns_per_call
            .saturating_sub(result.direct_ns_per_call)
    );
    assert_eq!(
        measure_overhead(0).expect_err("zero").code(),
        "config_invalid"
    );
    assert!(measure_overhead(10_000_001).is_err());
}

// ---- CLI ----

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn run_cli(items: &[&str]) -> (i32, String, String) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = cli::run(
        &args(items),
        Cursor::new(Vec::new()),
        &mut stdout,
        &mut stderr,
    );
    (
        code,
        String::from_utf8(stdout).expect("utf-8"),
        String::from_utf8(stderr).expect("utf-8"),
    )
}

fn temp_path(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("rust-mcp-gateway-{}-{name}", std::process::id()))
}

#[test]
fn the_cli_prints_help_and_version() {
    let (code, out, _) = run_cli(&["--help"]);
    assert_eq!((code, out.contains("usage:")), (0, true));
    let (code, out, _) = run_cli(&["help"]);
    assert_eq!((code, out.contains("serve --config")), (0, true));
    let (code, out, _) = run_cli(&["--version"]);
    assert_eq!(code, 0);
    assert!(out.starts_with("trysac-rust-mcp-gateway "));
}

#[test]
fn the_cli_rejects_unknown_commands() {
    let (code, _, err) = run_cli(&[]);
    assert_eq!((code, err.contains("usage:")), (2, true));
    let (code, _, err) = run_cli(&["frobnicate"]);
    assert_eq!((code, err.contains("usage:")), (2, true));
}

#[test]
fn the_cli_runs_the_benchmark() {
    let (code, out, _) = run_cli(&["bench", "20"]);
    assert_eq!(code, 0);
    let parsed: Value = serde_json::from_str(out.trim()).expect("JSON");
    assert_eq!(parsed["iterations"], 20);
    assert!(parsed.get("overhead_ns_per_call").is_some());
    let (code, out, _) = run_cli(&["bench"]);
    assert_eq!((code, out.contains("100000")), (0, true));
    let (code, _, err) = run_cli(&["bench", "many"]);
    assert_eq!((code, err.contains("must be a number")), (2, true));
    let (code, _, err) = run_cli(&["bench", "0"]);
    assert_eq!((code, err.contains("config_invalid")), (1, true));
}

#[test]
fn serve_validates_its_options() {
    let cases: [&[&str]; 7] = [
        &["serve"],
        &["serve", "--config"],
        &["serve", "--bogus"],
        &["serve", "--config", "c.json", "--"],
        &["serve", "--", "cat"],
        &["serve", "--client"],
        &["serve", "--audit"],
    ];
    for case in cases {
        let (code, _, err) = run_cli(case);
        assert_eq!(code, 2, "case {case:?}");
        assert!(err.starts_with("error: "), "case {case:?}");
    }
}

#[test]
fn serve_reports_configuration_and_spawn_failures() {
    let missing = temp_path("missing.json");
    let missing_text = missing.to_string_lossy().into_owned();
    let (code, _, err) = run_cli(&["serve", "--config", &missing_text, "--", "cat"]);
    assert_eq!((code, err.contains("io_error")), (1, true));

    let config_path = temp_path("spawn-failure.json");
    std::fs::write(&config_path, r#"{"allowed_tools": ["echo"]}"#).expect("write config");
    let config_text = config_path.to_string_lossy().into_owned();
    let program = "definitely-not-a-real-program-xyz";
    let (code, _, err) = run_cli(&["serve", "--config", &config_text, "--", program]);
    assert_eq!((code, err.contains("io_error")), (1, true));
    std::fs::write(&config_path, "{broken").expect("write config");
    let (code, _, err) = run_cli(&["serve", "--config", &config_text, "--", "cat"]);
    assert_eq!((code, err.contains("parse_error")), (1, true));
    std::fs::remove_file(&config_path).expect("cleanup");
}

#[cfg(unix)]
#[test]
fn serve_runs_a_session_to_the_end_of_input() {
    let config_path = temp_path("session.json");
    let audit_path = temp_path("session-audit.jsonl");
    std::fs::write(&config_path, r#"{"allowed_tools": ["echo"]}"#).expect("write config");
    let config_text = config_path.to_string_lossy().into_owned();
    let audit_text = audit_path.to_string_lossy().into_owned();
    let items = [
        "serve",
        "--config",
        &config_text,
        "--client",
        "agent-1",
        "--audit",
        &audit_text,
        "--",
        "cat",
    ];
    let (code, out, _) = run_cli(&items);
    assert_eq!((code, out.is_empty()), (0, true));
    std::fs::remove_file(&config_path).expect("cleanup");
    std::fs::remove_file(&audit_path).expect("cleanup");
}
