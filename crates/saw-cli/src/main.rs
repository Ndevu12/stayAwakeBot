//! The `saw` command.

use saw_cli::arguments::{self, Outcome};
use saw_cli::commands;
use saw_model::release::RELEASE;
use saw_platform::env::Environment;
use saw_platform::programs::ExitCode;
use saw_platform::terminal;
use saw_present::command_line::help;

const REFUSED: u8 = 2;
const NOT_PORTED: u8 = 3;

fn main() -> ExitCode {
    let mut argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.first().map(String::as_str) == Some("sec") {
        argv.remove(0);
    }
    match arguments::parse(&commands::root(), &argv) {
        Ok(Outcome::Version) => {
            println!("saw (stayawakebot) {RELEASE}");
            ExitCode::SUCCESS
        }
        Ok(Outcome::Help(path)) => {
            let (command, prog) = commands::command_at(&commands::root(), &path);
            print!("{}", help::render(&command, &prog, terminal::columns(&Environment::from_process())));
            ExitCode::SUCCESS
        }
        Ok(Outcome::Run(_)) => {
            eprintln!("saw: this command is not yet available in this build");
            ExitCode::from(NOT_PORTED)
        }
        Err(refused) => {
            eprintln!("{}: error: {}", refused.prog, refused.message);
            ExitCode::from(REFUSED)
        }
    }
}
