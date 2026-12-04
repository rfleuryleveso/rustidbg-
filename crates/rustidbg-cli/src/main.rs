//! `rustidbg`: see [`rustidbg_cli::USAGE`].

use std::cell::RefCell;
use std::process::ExitCode;
use std::rc::Rc;

fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("run") => {}
        Some("help" | "--help" | "-h") | None => {
            print!("{}", rustidbg_cli::USAGE);
            return ExitCode::SUCCESS;
        }
        Some(c) => {
            eprintln!("rustidbg: unknown command {c}\n\n{}", rustidbg_cli::USAGE);
            return ExitCode::from(2);
        }
    }
    let opts = match rustidbg_cli::parse(&args[1..]) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("rustidbg: {e}\n\n{}", rustidbg_cli::USAGE);
            return ExitCode::from(2);
        }
    };
    let err: Rc<RefCell<Box<dyn std::io::Write>>> =
        Rc::new(RefCell::new(Box::new(std::io::stderr())));
    match rustidbg_cli::run(&opts, &mut std::io::stdout(), err) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rustidbg: {e}");
            ExitCode::FAILURE
        }
    }
}
