//! Newline-delimited message framing with a hard size limit.

use std::io::{BufRead, Read};

use crate::error::Error;

const DRAIN_CHUNK: u64 = 8192;

/// One framed message read from a stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    /// The stream ended.
    Eof,
    /// A complete line without its terminator.
    Text(String),
    /// The line was longer than the limit; it was skipped up to its end.
    TooLong,
}

/// Reads one line of at most `max_bytes` bytes. A longer line is never buffered beyond the limit:
/// the rest of it is read and discarded in small chunks, and [`Line::TooLong`] is returned.
///
/// # Errors
///
/// Returns [`Error::Io`] when the underlying reader fails.
pub fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<Line, Error> {
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buffer = Vec::new();
    let read = reader.by_ref().take(limit).read_until(b'\n', &mut buffer)?;
    if read == 0 {
        return Ok(Line::Eof);
    }
    if buffer.last() == Some(&b'\n') {
        buffer.pop();
        if buffer.last() == Some(&b'\r') {
            buffer.pop();
        }
    } else if buffer.len() > max_bytes {
        skip_rest_of_line(reader)?;
        return Ok(Line::TooLong);
    }
    Ok(Line::Text(String::from_utf8_lossy(&buffer).into_owned()))
}

fn skip_rest_of_line<R: BufRead>(reader: &mut R) -> Result<(), Error> {
    let mut chunk = Vec::new();
    loop {
        chunk.clear();
        let read = reader
            .by_ref()
            .take(DRAIN_CHUNK)
            .read_until(b'\n', &mut chunk)?;
        if read == 0 || chunk.last() == Some(&b'\n') {
            return Ok(());
        }
    }
}
