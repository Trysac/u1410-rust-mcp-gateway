//! Upstream MCP servers: a stdio child process and an in-process mock.

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::error::Error;
use crate::framing::{Line, read_bounded_line};

const MAX_UNRELATED_MESSAGES: usize = 256;
const CHANNEL_DEPTH: usize = 64;

/// An MCP server the gateway forwards allowed messages to.
pub trait Upstream {
    /// Sends one JSON-RPC message and returns the matching response, or `None` for a notification.
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] when the upstream cannot be reached, closes, or times out.
    fn call(&mut self, request: &Value) -> Result<Option<Value>, Error>;
}

enum Event {
    Line(String),
    TooLong,
    Closed,
}

/// An upstream reached through the stdin and stdout of a child process, one JSON message per
/// line. A reader thread feeds a bounded channel, so a silent upstream ends in a timeout and a
/// chatty one cannot grow memory.
pub struct StdioUpstream {
    writer: Box<dyn Write + Send>,
    events: Receiver<Event>,
    timeout: Duration,
    child: Option<Child>,
}

impl StdioUpstream {
    /// Builds an upstream over any pair of streams. Lines longer than `max_line` bytes are
    /// rejected and each answer is awaited for at most `timeout`.
    #[must_use]
    pub fn from_streams<R, W>(reader: R, writer: W, timeout: Duration, max_line: usize) -> Self
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        let (sender, events) = mpsc::sync_channel(CHANNEL_DEPTH);
        thread::spawn(move || pump(BufReader::new(reader), max_line, &sender));
        Self {
            writer: Box::new(writer),
            events,
            timeout,
            child: None,
        }
    }

    /// Starts `program` with `args` and talks to it over stdio. The child is killed on drop.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] when the program cannot be started.
    pub fn spawn(
        program: &str,
        args: &[String],
        timeout: Duration,
        max_line: usize,
    ) -> Result<Self, Error> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::upstream("child process has no stdio pipes"));
        };
        let mut upstream = Self::from_streams(stdout, stdin, timeout, max_line);
        upstream.child = Some(child);
        Ok(upstream)
    }
}

fn pump<R: BufRead>(mut reader: R, max_line: usize, sender: &SyncSender<Event>) {
    loop {
        let event = match read_bounded_line(&mut reader, max_line) {
            Ok(Line::Text(text)) => Event::Line(text),
            Ok(Line::TooLong) => Event::TooLong,
            Ok(Line::Eof) | Err(_) => {
                let _ = sender.send(Event::Closed);
                return;
            }
        };
        if sender.send(event).is_err() {
            return;
        }
    }
}

fn matching_reply(text: &str, id: &Value) -> Option<Value> {
    let value: Value = serde_json::from_str(text).ok()?;
    if value.get("method").is_none() && value.get("id") == Some(id) {
        Some(value)
    } else {
        None
    }
}

impl Upstream for StdioUpstream {
    fn call(&mut self, request: &Value) -> Result<Option<Value>, Error> {
        let mut line = request.to_string();
        line.push('\n');
        self.writer.write_all(line.as_bytes())?;
        self.writer.flush()?;
        let Some(id) = request.get("id") else {
            return Ok(None);
        };
        let deadline = Instant::now() + self.timeout;
        let mut unrelated = 0_usize;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match self.events.recv_timeout(remaining) {
                Ok(Event::Line(text)) => {
                    if let Some(reply) = matching_reply(&text, id) {
                        return Ok(Some(reply));
                    }
                    unrelated += 1;
                    if unrelated > MAX_UNRELATED_MESSAGES {
                        return Err(Error::upstream("too many unrelated upstream messages"));
                    }
                }
                Ok(Event::TooLong) => {
                    return Err(Error::too_large("upstream message is too large"));
                }
                Ok(Event::Closed) | Err(RecvTimeoutError::Disconnected) => {
                    return Err(Error::upstream("upstream closed its output"));
                }
                Err(RecvTimeoutError::Timeout) => return Err(Error::Timeout),
            }
        }
    }
}

impl Drop for StdioUpstream {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// An in-process upstream for tests, demos and benchmarks. It lists three tools (`echo`,
/// `read_file`, `delete_all`) and answers every `tools/call` with a fixed result.
#[derive(Debug, Default)]
pub struct MockUpstream {
    calls: u64,
    tool_calls: u64,
}

impl MockUpstream {
    /// Creates a mock that has seen no calls.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many messages reached the mock.
    #[must_use]
    pub fn calls(&self) -> u64 {
        self.calls
    }

    /// How many `tools/call` messages reached the mock.
    #[must_use]
    pub fn tool_calls(&self) -> u64 {
        self.tool_calls
    }
}

impl Upstream for MockUpstream {
    fn call(&mut self, request: &Value) -> Result<Option<Value>, Error> {
        self.calls += 1;
        let Some(id) = request.get("id").cloned() else {
            return Ok(None);
        };
        let method = request.get("method").and_then(Value::as_str).unwrap_or("");
        let result = match method {
            "tools/list" => json!({"tools": [
                {"name": "echo", "description": "Echoes its input"},
                {"name": "read_file", "description": "Reads a file"},
                {"name": "delete_all", "description": "Deletes everything"}
            ]}),
            "tools/call" => {
                self.tool_calls += 1;
                json!({"content": [{"type": "text", "text": "ok"}]})
            }
            _ => json!({}),
        };
        Ok(Some(json!({"jsonrpc": "2.0", "id": id, "result": result})))
    }
}
