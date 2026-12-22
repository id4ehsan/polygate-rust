use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // `cargo xtask` passes the subcommand first; also tolerate the
    // literal `xtask` token when invoked via a cargo alias.
    let args: Vec<String> = if args.first().map(|a| a == "xtask").unwrap_or(false) {
        args[1..].to_vec()
    } else {
        args
    };
    let cmd = match xtask::parse_args(&args) {
        Ok(cmd) => cmd,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let cwd = std::env::current_dir().unwrap_or_else(|_| ".".into());
    let root = match xtask::find_root(&cwd) {
        Ok(root) => root,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    match xtask::run(cmd, &root) {
        Ok(message) => {
            if !message.is_empty() {
                println!("{message}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("xtask failed: {e}");
            ExitCode::FAILURE
        }
    }
}
