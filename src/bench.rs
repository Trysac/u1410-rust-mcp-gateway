//! Measures the per-call overhead of the gateway against the mock upstream.

use std::hint::black_box;
use std::io;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::backend::{MockUpstream, Upstream};
use crate::config::Config;
use crate::error::Error;
use crate::gateway::Gateway;
use crate::trail::SystemClock;

/// Most iterations a measurement accepts.
pub const MAX_ITERATIONS: u64 = 10_000_000;

/// Result of [`measure_overhead`]. All values are nanoseconds per call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overhead {
    /// How many calls each side was timed over.
    pub iterations: u64,
    /// Parse, mock upstream and serialize, with no policy.
    pub direct_ns_per_call: u64,
    /// The same call through the gateway: policy, redaction and audit line included.
    pub gateway_ns_per_call: u64,
    /// The difference: what the gateway adds to one call.
    pub overhead_ns_per_call: u64,
}

fn request_line() -> String {
    let request = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "echo", "arguments": {"text": "hello", "api_key": "not-a-real-key"}}
    });
    request.to_string()
}

fn parse(line: &str) -> Result<Value, Error> {
    serde_json::from_str(line).map_err(|_| Error::parse("benchmark request"))
}

fn per_call(elapsed: Duration, iterations: u64) -> u64 {
    u64::try_from(elapsed.as_nanos() / u128::from(iterations)).unwrap_or(u64::MAX)
}

fn time_direct(line: &str, iterations: u64) -> Result<u64, Error> {
    let mut upstream = MockUpstream::new();
    let started = Instant::now();
    for _ in 0..iterations {
        let request = parse(black_box(line))?;
        let reply = upstream.call(&request)?;
        black_box(reply.as_ref().map(Value::to_string));
    }
    Ok(per_call(started.elapsed(), iterations))
}

fn time_gateway(line: &str, iterations: u64) -> Result<u64, Error> {
    let config = Config::new(["echo"]).with_rate_limit(u32::MAX, u32::MAX)?;
    let audit = Box::new(io::sink());
    let clock = Box::new(SystemClock::new());
    let mut gateway = Gateway::new(config, MockUpstream::new(), audit, clock);
    let first = gateway.handle_line("bench", line);
    if !first.is_some_and(|reply| reply.contains("\"result\"")) {
        return Err(Error::upstream("benchmark request was not allowed"));
    }
    let started = Instant::now();
    for _ in 0..iterations {
        black_box(gateway.handle_line("bench", black_box(line)));
    }
    Ok(per_call(started.elapsed(), iterations))
}

/// Times `iterations` allowed `tools/call` requests with and without the gateway, both against
/// the in-process [`MockUpstream`], so the difference is the gateway's own cost (policy checks,
/// redaction, audit line, JSON handling) with no process or network in the way.
///
/// # Errors
///
/// Returns [`Error::Config`] when `iterations` is zero or above [`MAX_ITERATIONS`].
pub fn measure_overhead(iterations: u64) -> Result<Overhead, Error> {
    if iterations == 0 || iterations > MAX_ITERATIONS {
        return Err(Error::config("iterations must be 1 to 10000000"));
    }
    let line = request_line();
    let direct = time_direct(&line, iterations)?;
    let proxied = time_gateway(&line, iterations)?;
    Ok(Overhead {
        iterations,
        direct_ns_per_call: direct,
        gateway_ns_per_call: proxied,
        overhead_ns_per_call: proxied.saturating_sub(direct),
    })
}
