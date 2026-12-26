//! The crate error type.

use std::fmt;
use std::io;

const MAX_MESSAGE_CHARS: usize = 200;

/// Every failure the crate reports, each with a stable machine-readable [`Error::code`].
///
/// Messages never carry more than 200 characters of input.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The configuration is invalid.
    Config(String),
    /// An input exceeded a size or nesting limit.
    InputTooLarge(String),
    /// An input was not valid JSON.
    Parse(String),
    /// An I/O operation failed.
    Io(String),
    /// The upstream server misbehaved or closed its streams.
    Upstream(String),
    /// The upstream server did not answer within the timeout.
    Timeout,
}

impl Error {
    /// Stable machine-readable code of this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Config(_) => "config_invalid",
            Self::InputTooLarge(_) => "input_too_large",
            Self::Parse(_) => "parse_error",
            Self::Io(_) => "io_error",
            Self::Upstream(_) => "upstream_error",
            Self::Timeout => "upstream_timeout",
        }
    }

    /// Human-readable message, at most 200 characters.
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::Config(text)
            | Self::InputTooLarge(text)
            | Self::Parse(text)
            | Self::Io(text)
            | Self::Upstream(text) => text,
            Self::Timeout => "upstream did not answer in time",
        }
    }

    pub(crate) fn config(message: &str) -> Self {
        Self::Config(clip_message(message))
    }

    pub(crate) fn too_large(message: &str) -> Self {
        Self::InputTooLarge(clip_message(message))
    }

    pub(crate) fn parse(message: &str) -> Self {
        Self::Parse(clip_message(message))
    }

    pub(crate) fn upstream(message: &str) -> Self {
        Self::Upstream(clip_message(message))
    }
}

fn clip_message(text: &str) -> String {
    text.chars().take(MAX_MESSAGE_CHARS).collect()
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.message())
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(clip_message(&error.to_string()))
    }
}
