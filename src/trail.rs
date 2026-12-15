//! The audit trail: clocks, verdicts and the one-line JSON audit record.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::redact::clip;

const MAX_AUDIT_ARGUMENT_BYTES: usize = 16_384;
const MILLIS_PER_DAY: u64 = 86_400_000;

/// A source of time, injected so tests are deterministic.
pub trait Clock {
    /// Wall-clock time as milliseconds since the Unix epoch, for audit timestamps.
    fn unix_millis(&self) -> u64;
    /// A monotonic counter in microseconds, for durations and rate limiting.
    fn monotonic_micros(&self) -> u64;
}

/// The real clock.
#[derive(Debug, Clone, Copy)]
pub struct SystemClock {
    started: Instant,
}

impl SystemClock {
    /// Creates a clock whose monotonic counter starts at zero now.
    #[must_use]
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn unix_millis(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
            })
    }

    fn monotonic_micros(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_micros()).unwrap_or(u64::MAX)
    }
}

/// The outcome of one `tools/call`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The call was forwarded to the upstream.
    Allowed,
    /// The tool is not on the allowlist.
    DeniedTool,
    /// The client is over its call limit.
    RateLimited,
    /// The arguments matched a forbidden pattern or were nested too deeply.
    Blocked,
    /// The request was malformed.
    Invalid,
    /// The call was allowed but the upstream failed.
    UpstreamError,
}

impl Verdict {
    /// The stable string written to the audit log.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::DeniedTool => "denied_tool",
            Self::RateLimited => "rate_limited",
            Self::Blocked => "blocked",
            Self::Invalid => "invalid",
            Self::UpstreamError => "upstream_error",
        }
    }
}

/// One audit entry. The `arguments` must already be redacted.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditRecord {
    /// Wall-clock time in milliseconds since the Unix epoch.
    pub time_ms: u64,
    /// The client the call came from.
    pub client: String,
    /// The requested tool name.
    pub tool: String,
    /// The outcome.
    pub verdict: Verdict,
    /// How long the gateway took, in microseconds.
    pub duration_us: u64,
    /// The redacted arguments.
    pub arguments: Value,
}

impl AuditRecord {
    /// Renders the record as one JSON line (without the trailing newline). Arguments whose JSON
    /// text exceeds 16 KiB are replaced by `"[TRUNCATED]"` so a log line stays bounded.
    #[must_use]
    pub fn to_line(&self) -> String {
        let too_big = self.arguments.to_string().len() > MAX_AUDIT_ARGUMENT_BYTES;
        let arguments = if too_big {
            Value::String("[TRUNCATED]".to_owned())
        } else {
            self.arguments.clone()
        };
        let record = json!({
            "time": rfc3339(self.time_ms),
            "time_unix_ms": self.time_ms,
            "client": clip(&self.client),
            "tool": clip(&self.tool),
            "verdict": self.verdict.as_str(),
            "duration_us": self.duration_us,
            "arguments": arguments
        });
        record.to_string()
    }
}

/// Formats Unix milliseconds as an RFC 3339 UTC timestamp, for example
/// `2023-11-14T22:13:20.000Z`.
#[must_use]
pub fn rfc3339(unix_millis: u64) -> String {
    let days = i64::try_from(unix_millis / MILLIS_PER_DAY).unwrap_or(0);
    let millis_of_day = unix_millis % MILLIS_PER_DAY;
    let (year, month, day) = civil_from_days(days);
    let seconds = millis_of_day / 1000;
    let hour = seconds / 3600;
    let minute = (seconds / 60) % 60;
    let second = seconds % 60;
    let milli = millis_of_day % 1000;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{milli:03}Z")
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}
