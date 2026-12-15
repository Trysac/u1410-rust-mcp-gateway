// The README is the crate documentation, so its usage example runs as a doc test.
#![doc = include_str!("../README.md")]
#![warn(missing_docs)]

pub mod backend;
pub mod bench;
pub mod cli;
pub mod config;
pub mod error;
pub mod framing;
pub mod gateway;
pub mod pattern;
pub mod ratelimit;
mod redact;
pub mod session;
pub mod trail;

pub use backend::{MockUpstream, StdioUpstream, Upstream};
pub use bench::{Overhead, measure_overhead};
pub use config::{Config, RateLimit};
pub use error::Error;
pub use framing::{Line, read_bounded_line};
pub use gateway::{Gateway, Stats, rpc_error};
pub use pattern::Pattern;
pub use ratelimit::RateLimiter;
pub use session::serve;
pub use trail::{AuditRecord, Clock, SystemClock, Verdict, rfc3339};
