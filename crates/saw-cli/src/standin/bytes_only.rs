//! Runs a command whose arguments are not all text: as typed, with its exact bytes, when saw does
//! not govern it, and refused when saw does.

use std::env;
use std::ffi::OsString;

use saw_present::standin_messages::real_program_not_found;

use super::{found_programs, governing, naming, running, TOOLS};

/// Run a command line holding an argument that is not text. Gives the exit code.
pub fn run(argv: &[OsString]) -> i32 {
    let argv0 = argv.first().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    let base = naming::invoked_name(&argv0);
    let by_its_own_name = !TOOLS.iter().any(|tool| naming::same_file_name(&base, tool)) && env::var_os(naming::TOOL_VARIABLE).is_none();
    if by_its_own_name {
        return running::refused_for("git");
    }
    let Some(tool) = naming::tool_name(&argv0) else { return running::passthrough_bytes(argv) };
    if governing() {
        return running::refused_for(&tool);
    }
    match found_programs::real_tool(&tool) {
        Some(real) => running::run_real_bytes(&real, &argv[1..]),
        None => {
            eprintln!("{}", real_program_not_found(&tool));
            127
        }
    }
}

/// Give the arguments as text, none when one of them is not text.
pub fn as_text(argv: &[OsString]) -> Option<Vec<String>> {
    argv.iter().map(|argument| argument.to_str().map(str::to_string)).collect()
}
