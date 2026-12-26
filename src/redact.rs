//! Scanning and redaction of tool arguments.

use serde_json::{Map, Value};

use crate::config::Config;

const REDACTED: &str = "[REDACTED]";
const TRUNCATED: &str = "[TRUNCATED]";
const MAX_STRING_CHARS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scan {
    Clean,
    Forbidden,
    TooDeep,
}

pub(crate) fn clip(text: &str) -> String {
    if text.chars().count() <= MAX_STRING_CHARS {
        return text.to_owned();
    }
    let mut clipped: String = text.chars().take(MAX_STRING_CHARS).collect();
    clipped.push_str("...[truncated]");
    clipped
}

fn is_forbidden(text: &str, config: &Config) -> bool {
    if config.forbidden.is_empty() {
        return false;
    }
    let lower = text.to_lowercase();
    config
        .forbidden
        .iter()
        .any(|pattern| pattern.is_match_lower(&lower))
}

fn is_sensitive_key(key: &str, config: &Config) -> bool {
    let lower = key.to_lowercase();
    config
        .sensitive_keys
        .iter()
        .any(|word| lower.contains(word.as_str()))
}

pub(crate) fn scan(value: &Value, config: &Config) -> Scan {
    scan_at(value, config, 0)
}

fn scan_at(value: &Value, config: &Config, depth: usize) -> Scan {
    if depth > config.max_depth {
        return Scan::TooDeep;
    }
    match value {
        Value::String(text) => {
            if is_forbidden(text, config) {
                Scan::Forbidden
            } else {
                Scan::Clean
            }
        }
        Value::Array(items) => items
            .iter()
            .map(|item| scan_at(item, config, depth + 1))
            .find(|verdict| *verdict != Scan::Clean)
            .unwrap_or(Scan::Clean),
        Value::Object(map) => {
            for (key, item) in map {
                if is_forbidden(key, config) {
                    return Scan::Forbidden;
                }
                let verdict = scan_at(item, config, depth + 1);
                if verdict != Scan::Clean {
                    return verdict;
                }
            }
            Scan::Clean
        }
        _ => Scan::Clean,
    }
}

pub(crate) fn redact(value: &Value, config: &Config) -> Value {
    redact_at(value, config, 0)
}

fn redact_at(value: &Value, config: &Config, depth: usize) -> Value {
    if depth > config.max_depth {
        return Value::String(TRUNCATED.to_owned());
    }
    match value {
        Value::String(text) => {
            if is_forbidden(text, config) {
                Value::String(REDACTED.to_owned())
            } else {
                Value::String(clip(text))
            }
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| redact_at(item, config, depth + 1))
                .collect(),
        ),
        Value::Object(map) => redact_object(map, config, depth),
        other => other.clone(),
    }
}

fn redact_object(map: &Map<String, Value>, config: &Config, depth: usize) -> Value {
    let mut out = Map::new();
    for (key, value) in map {
        let shown_key = if is_forbidden(key, config) {
            REDACTED.to_owned()
        } else {
            clip(key)
        };
        let shown_value = if is_sensitive_key(key, config) {
            Value::String(REDACTED.to_owned())
        } else {
            redact_at(value, config, depth + 1)
        };
        out.insert(shown_key, shown_value);
    }
    Value::Object(out)
}
