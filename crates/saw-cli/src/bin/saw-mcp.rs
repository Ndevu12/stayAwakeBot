//! `saw-mcp`: the name editors already launch for `saw mcp`.

use saw_platform::programs::ExitCode;

fn main() -> ExitCode {
    saw_cli::mcp::answer_on_standard_streams()
}
