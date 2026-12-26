//! The stdio session loop.

use std::io::{BufRead, Write};

use serde_json::Value;

use crate::backend::Upstream;
use crate::error::Error;
use crate::framing::{Line, read_bounded_line};
use crate::gateway::{ERR_INVALID_REQUEST, Gateway, rpc_error};

/// Serves one client: reads one JSON-RPC message per line from `reader`, passes it through the
/// gateway and writes each response as one line to `writer`. Returns when the input ends. Blank
/// lines are ignored and lines over the configured size limit get a JSON-RPC error.
///
/// # Errors
///
/// Returns [`Error::Io`] when reading or writing fails.
pub fn serve<U, R, W>(
    gateway: &mut Gateway<U>,
    client: &str,
    mut reader: R,
    mut writer: W,
) -> Result<(), Error>
where
    U: Upstream,
    R: BufRead,
    W: Write,
{
    let limit = gateway.config().max_message_bytes();
    loop {
        match read_bounded_line(&mut reader, limit)? {
            Line::Eof => return Ok(()),
            Line::TooLong => {
                let reply = rpc_error(Value::Null, ERR_INVALID_REQUEST, "message too large");
                emit(&mut writer, &reply.to_string())?;
            }
            Line::Text(text) => {
                if text.trim().is_empty() {
                    continue;
                }
                if let Some(reply) = gateway.handle_line(client, &text) {
                    emit(&mut writer, &reply)?;
                }
            }
        }
    }
}

fn emit<W: Write>(writer: &mut W, line: &str) -> Result<(), Error> {
    writer.write_all(line.as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}
