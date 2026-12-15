//! Thin binary wrapper around [`rust_mcp_gateway::cli::run`].

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let code =
        rust_mcp_gateway::cli::run(&args, stdin.lock(), &mut stdout.lock(), &mut stderr.lock());
    std::process::exit(code);
}
