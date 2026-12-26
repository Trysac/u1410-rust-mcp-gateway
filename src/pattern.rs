//! Case-insensitive glob patterns for forbidden argument content.

use crate::error::Error;

/// Longest accepted pattern, in bytes.
pub const MAX_PATTERN_BYTES: usize = 256;

/// A case-insensitive glob that matches when its literal parts appear in order anywhere in the
/// text. `*` stands for any run of characters; a pattern without `*` is a substring match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    parts: Vec<String>,
}

impl Pattern {
    /// Compiles a glob.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] when the glob is longer than [`MAX_PATTERN_BYTES`] or holds no
    /// literal character besides `*`.
    pub fn new(glob: &str) -> Result<Self, Error> {
        if glob.len() > MAX_PATTERN_BYTES {
            return Err(Error::config("pattern is too long"));
        }
        let lower = glob.to_lowercase();
        let parts: Vec<String> = lower
            .split('*')
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect();
        if parts.is_empty() {
            return Err(Error::config("pattern needs a literal character"));
        }
        Ok(Self { parts })
    }

    /// Tells whether `text` matches the pattern.
    #[must_use]
    pub fn is_match(&self, text: &str) -> bool {
        self.is_match_lower(&text.to_lowercase())
    }

    pub(crate) fn is_match_lower(&self, lower: &str) -> bool {
        let mut rest = lower;
        for part in &self.parts {
            match rest.find(part.as_str()) {
                Some(index) => rest = &rest[index + part.len()..],
                None => return false,
            }
        }
        true
    }
}
