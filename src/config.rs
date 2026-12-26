//! Gateway policy: allowed tools, limits and forbidden patterns.

use std::collections::BTreeSet;
use std::time::Duration;

use serde_json::Value;

use crate::error::Error;
use crate::pattern::Pattern;

/// Largest accepted JSON configuration text, in bytes.
pub const MAX_CONFIG_BYTES: usize = 1 << 20;
/// Most tools a JSON configuration may allow.
pub const MAX_ALLOWED_TOOLS: usize = 1024;
const MAX_NAME_BYTES: usize = 256;
const MAX_MESSAGE_LIMIT: usize = 16 << 20;
const MAX_DEPTH_LIMIT: usize = 128;
const DEFAULT_FORBIDDEN: [&str; 2] = ["-----begin*private key-----", "rm -rf /"];
const DEFAULT_SENSITIVE_KEYS: [&str; 11] = [
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "api-key",
    "apikey",
    "authorization",
    "credential",
    "private_key",
    "cookie",
];

/// Token bucket parameters applied to every client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimit {
    /// Burst size: the most calls a client can make at once. At least 1.
    pub capacity: u32,
    /// Tokens added per second; `0` means no refill.
    pub refill_per_second: u32,
}

/// The gateway policy. Built with [`Config::new`] and the `with_*` methods, or from JSON.
#[derive(Debug, Clone)]
pub struct Config {
    pub(crate) allowed_tools: BTreeSet<String>,
    pub(crate) rate_limit: RateLimit,
    pub(crate) forbidden: Vec<Pattern>,
    pub(crate) sensitive_keys: Vec<String>,
    pub(crate) max_message_bytes: usize,
    pub(crate) max_depth: usize,
    pub(crate) max_clients: usize,
    pub(crate) upstream_timeout: Duration,
}

fn default_forbidden() -> Vec<Pattern> {
    DEFAULT_FORBIDDEN
        .iter()
        .filter_map(|glob| Pattern::new(glob).ok())
        .collect()
}

fn default_sensitive_keys() -> Vec<String> {
    DEFAULT_SENSITIVE_KEYS
        .iter()
        .map(|key| (*key).to_owned())
        .collect()
}

impl Config {
    /// Creates a policy that allows exactly the given tools, with default limits: 30 calls burst,
    /// 10 calls per second, 1 MiB messages, depth 32, 1024 tracked clients, 30 s upstream timeout,
    /// and default forbidden patterns and sensitive keys.
    #[must_use]
    pub fn new<I, S>(allowed_tools: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let allowed_tools = allowed_tools.into_iter().map(Into::into).collect();
        Self {
            allowed_tools,
            rate_limit: RateLimit {
                capacity: 30,
                refill_per_second: 10,
            },
            forbidden: default_forbidden(),
            sensitive_keys: default_sensitive_keys(),
            max_message_bytes: MAX_CONFIG_BYTES,
            max_depth: 32,
            max_clients: 1024,
            upstream_timeout: Duration::from_secs(30),
        }
    }

    /// Sets the per-client token bucket.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] when `capacity` is zero.
    pub fn with_rate_limit(mut self, capacity: u32, refill: u32) -> Result<Self, Error> {
        if capacity == 0 {
            return Err(Error::config("rate limit capacity must be at least 1"));
        }
        self.rate_limit = RateLimit {
            capacity,
            refill_per_second: refill,
        };
        Ok(self)
    }

    /// Replaces the forbidden argument patterns (see [`Pattern`]).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] when a pattern is invalid.
    pub fn with_forbidden<I, S>(mut self, patterns: I) -> Result<Self, Error>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.forbidden = patterns
            .into_iter()
            .map(|glob| Pattern::new(glob.as_ref()))
            .collect::<Result<Vec<Pattern>, Error>>()?;
        Ok(self)
    }

    /// Replaces the argument keys whose values are redacted in the audit log. A key matches when
    /// it contains one of these words, ignoring case.
    #[must_use]
    pub fn with_sensitive_keys<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.sensitive_keys = keys
            .into_iter()
            .map(|key| key.as_ref().to_lowercase())
            .collect();
        self
    }

    /// Sets the largest accepted message, in bytes (1 to 16 MiB).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] when the value is out of range.
    pub fn with_max_message_bytes(mut self, bytes: usize) -> Result<Self, Error> {
        if bytes == 0 || bytes > MAX_MESSAGE_LIMIT {
            return Err(Error::config("max message bytes must be 1 to 16 MiB"));
        }
        self.max_message_bytes = bytes;
        Ok(self)
    }

    /// Sets the deepest accepted argument nesting (1 to 128).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] when the value is out of range.
    pub fn with_max_depth(mut self, depth: usize) -> Result<Self, Error> {
        if depth == 0 || depth > MAX_DEPTH_LIMIT {
            return Err(Error::config("max depth must be 1 to 128"));
        }
        self.max_depth = depth;
        Ok(self)
    }

    /// Sets how many clients the rate limiter tracks before evicting the least recently refilled.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] when the value is zero.
    pub fn with_max_clients(mut self, clients: usize) -> Result<Self, Error> {
        if clients == 0 {
            return Err(Error::config("max clients must be at least 1"));
        }
        self.max_clients = clients;
        Ok(self)
    }

    /// Sets how long the gateway waits for an upstream answer.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] when the timeout is zero.
    pub fn with_upstream_timeout(mut self, timeout: Duration) -> Result<Self, Error> {
        if timeout.is_zero() {
            return Err(Error::config("upstream timeout must not be zero"));
        }
        self.upstream_timeout = timeout;
        Ok(self)
    }

    /// Tells whether `tool` is on the allowlist.
    #[must_use]
    pub fn allows(&self, tool: &str) -> bool {
        self.allowed_tools.contains(tool)
    }

    /// How long the gateway waits for an upstream answer.
    #[must_use]
    pub fn upstream_timeout(&self) -> Duration {
        self.upstream_timeout
    }

    /// The largest accepted message, in bytes.
    #[must_use]
    pub fn max_message_bytes(&self) -> usize {
        self.max_message_bytes
    }

    /// Builds a policy from JSON text. Keys: `allowed_tools` (required), `rate_limit`
    /// (`capacity`, `refill_per_second`), `forbidden_patterns`, `sensitive_keys`, `timeout_ms`,
    /// `max_message_bytes`. Unknown keys are rejected so a typo never silently weakens the policy.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InputTooLarge`] for text over [`MAX_CONFIG_BYTES`], [`Error::Parse`] for
    /// invalid JSON and [`Error::Config`] for a wrong shape or value.
    pub fn from_json(text: &str) -> Result<Self, Error> {
        if text.len() > MAX_CONFIG_BYTES {
            return Err(Error::too_large("configuration is too large"));
        }
        let value = parse_json(text)?;
        let Some(object) = value.as_object() else {
            return Err(Error::config("configuration must be a JSON object"));
        };
        if !object.contains_key("allowed_tools") {
            return Err(Error::config("allowed_tools is required"));
        }
        let mut config = Self::new(Vec::<String>::new());
        for (key, value) in object {
            config = config.apply(key, value)?;
        }
        Ok(config)
    }

    fn apply(self, key: &str, value: &Value) -> Result<Self, Error> {
        match key {
            "allowed_tools" => {
                let names = string_list(value, key)?;
                check_tool_names(&names)?;
                Ok(Self {
                    allowed_tools: names.into_iter().collect(),
                    ..self
                })
            }
            "rate_limit" => {
                let Some(limit) = value.as_object() else {
                    return Err(Error::config("rate_limit must be an object"));
                };
                let capacity = small_uint(limit.get("capacity"), "capacity")?;
                let refill = small_uint(limit.get("refill_per_second"), "refill_per_second")?;
                self.with_rate_limit(capacity, refill)
            }
            "forbidden_patterns" => self.with_forbidden(string_list(value, key)?),
            "sensitive_keys" => Ok(self.with_sensitive_keys(string_list(value, key)?)),
            "timeout_ms" => {
                let millis = small_uint(Some(value), key)?;
                self.with_upstream_timeout(Duration::from_millis(u64::from(millis)))
            }
            "max_message_bytes" => {
                let bytes = small_uint(Some(value), key)?;
                self.with_max_message_bytes(usize::try_from(bytes).unwrap_or(usize::MAX))
            }
            _ => Err(Error::config(&format!("unknown configuration key: {key}"))),
        }
    }
}

fn parse_json(text: &str) -> Result<Value, Error> {
    serde_json::from_str(text).map_err(|_| Error::parse("configuration is not valid JSON"))
}

fn small_uint(value: Option<&Value>, field: &str) -> Result<u32, Error> {
    value
        .and_then(Value::as_u64)
        .and_then(|number| u32::try_from(number).ok())
        .ok_or_else(|| Error::config(&format!("{field} must be a small unsigned integer")))
}

fn string_list(value: &Value, field: &str) -> Result<Vec<String>, Error> {
    let not_list = || Error::config(&format!("{field} must be an array of strings"));
    let items = value.as_array().ok_or_else(not_list)?;
    items
        .iter()
        .map(|item| item.as_str().map(str::to_owned).ok_or_else(not_list))
        .collect()
}

fn check_tool_names(names: &[String]) -> Result<(), Error> {
    if names.len() > MAX_ALLOWED_TOOLS {
        return Err(Error::too_large("too many allowed tools"));
    }
    if names
        .iter()
        .any(|name| name.is_empty() || name.len() > MAX_NAME_BYTES)
    {
        return Err(Error::config("tool names must be 1 to 256 bytes"));
    }
    Ok(())
}
