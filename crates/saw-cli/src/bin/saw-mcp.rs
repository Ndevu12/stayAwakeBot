//! `saw-mcp`: the name editors already launch for `saw mcp`.

use saw_cli::in_process::version_line;
use saw_platform::programs::ExitCode;

fn main() -> ExitCode {
    if std::env::args_os().nth(1).is_some_and(|word| word == "--version") {
        println!("{}", version_line());
        return ExitCode::SUCCESS;
    }
    saw_cli::mcp::answer_on_standard_streams()
}
