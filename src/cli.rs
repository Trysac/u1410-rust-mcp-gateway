//! The command-line front end: `serve` and `bench`.

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, Read, Write};

use crate::backend::StdioUpstream;
use crate::bench::measure_overhead;
use crate::config::{Config, MAX_CONFIG_BYTES};
use crate::error::Error;
use crate::gateway::Gateway;
use crate::session::serve;
use crate::trail::SystemClock;

const EXIT_OK: i32 = 0;
const EXIT_FAILURE: i32 = 1;
const EXIT_USAGE: i32 = 2;
const DEFAULT_ITERATIONS: u64 = 100_000;

const USAGE: &str = concat!(
    "usage:\n",
    "  serve --config FILE [--client NAME] [--audit FILE] -- COMMAND [ARGS...]\n",
    "  bench [ITERATIONS]\n",
    "  --version | --help\n"
);

const VERSION: &str = concat!(env!("CARGO_PKG_NAME"), " ", env!("CARGO_PKG_VERSION"), "\n");

struct ServeOptions {
    config: String,
    client: String,
    audit: Option<String>,
    program: String,
    args: Vec<String>,
}

/// Runs the command line and returns the process exit code: 0 on success, 1 on a runtime failure
/// and 2 on a usage error. `stdin` and `stdout` carry the client side of the `serve` session;
/// `stderr` receives diagnostics.
pub fn run<R, W, E>(args: &[String], stdin: R, stdout: &mut W, stderr: &mut E) -> i32
where
    R: BufRead,
    W: Write,
    E: Write,
{
    let Some((command, rest)) = args.split_first() else {
        let _ = write!(stderr, "{USAGE}");
        return EXIT_USAGE;
    };
    match command.as_str() {
        "serve" => serve_command(rest, stdin, stdout, stderr),
        "bench" => bench_command(rest, stdout, stderr),
        "--version" => {
            let _ = write!(stdout, "{VERSION}");
            EXIT_OK
        }
        "--help" | "help" => {
            let _ = write!(stdout, "{USAGE}");
            EXIT_OK
        }
        _ => {
            let _ = write!(stderr, "{USAGE}");
            EXIT_USAGE
        }
    }
}

fn next_value(iter: &mut std::slice::Iter<'_, String>, name: &str) -> Result<String, String> {
    iter.next()
        .cloned()
        .ok_or_else(|| format!("{name} needs a value"))
}

fn parse_serve(args: &[String]) -> Result<ServeOptions, String> {
    let mut config = None;
    let mut client = "stdio".to_owned();
    let mut audit = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--config" => config = Some(next_value(&mut iter, "--config")?),
            "--client" => client = next_value(&mut iter, "--client")?,
            "--audit" => audit = Some(next_value(&mut iter, "--audit")?),
            "--" => {
                let program = next_value(&mut iter, "--")?;
                let rest: Vec<String> = iter.cloned().collect();
                let config = config.ok_or("--config is required")?;
                return Ok(ServeOptions {
                    config,
                    client,
                    audit,
                    program,
                    args: rest,
                });
            }
            other => {
                let shown: String = other.chars().take(50).collect();
                return Err(format!("unknown option {shown}"));
            }
        }
    }
    Err("missing -- before the upstream command".to_owned())
}

fn load_config(path: &str) -> Result<Config, Error> {
    let file = File::open(path)?;
    let limit = u64::try_from(MAX_CONFIG_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut text = String::new();
    file.take(limit).read_to_string(&mut text)?;
    Config::from_json(&text)
}

fn run_serve<R: BufRead, W: Write>(
    options: &ServeOptions,
    stdin: R,
    stdout: &mut W,
) -> Result<(), Error> {
    let config = load_config(&options.config)?;
    let audit: Box<dyn Write> = match &options.audit {
        Some(path) => Box::new(OpenOptions::new().create(true).append(true).open(path)?),
        None => Box::new(io::stderr()),
    };
    let upstream = StdioUpstream::spawn(
        &options.program,
        &options.args,
        config.upstream_timeout(),
        config.max_message_bytes(),
    )?;
    let mut gateway = Gateway::new(config, upstream, audit, Box::new(SystemClock::new()));
    serve(&mut gateway, &options.client, stdin, stdout)
}

fn serve_command<R, W, E>(rest: &[String], stdin: R, stdout: &mut W, stderr: &mut E) -> i32
where
    R: BufRead,
    W: Write,
    E: Write,
{
    let options = match parse_serve(rest) {
        Ok(options) => options,
        Err(message) => {
            let _ = writeln!(stderr, "error: {message}");
            return EXIT_USAGE;
        }
    };
    match run_serve(&options, stdin, stdout) {
        Ok(()) => EXIT_OK,
        Err(error) => {
            let _ = writeln!(stderr, "error: {error}");
            EXIT_FAILURE
        }
    }
}

fn bench_command<W: Write, E: Write>(rest: &[String], stdout: &mut W, stderr: &mut E) -> i32 {
    let iterations = match rest.first() {
        None => DEFAULT_ITERATIONS,
        Some(text) => {
            if let Ok(number) = text.parse::<u64>() {
                number
            } else {
                let _ = writeln!(stderr, "error: ITERATIONS must be a number");
                return EXIT_USAGE;
            }
        }
    };
    match measure_overhead(iterations) {
        Ok(result) => {
            let _ = writeln!(
                stdout,
                "{{\"iterations\":{},\"direct_ns_per_call\":{},\"gateway_ns_per_call\":{},\"overhead_ns_per_call\":{}}}",
                result.iterations,
                result.direct_ns_per_call,
                result.gateway_ns_per_call,
                result.overhead_ns_per_call
            );
            EXIT_OK
        }
        Err(error) => {
            let _ = writeln!(stderr, "error: {error}");
            EXIT_FAILURE
        }
    }
}
