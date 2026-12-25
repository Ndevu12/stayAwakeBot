//! saw's git stand-in for its own tests: asks the saw program `SAW_BIN` or PATH names in place of
//! the engine in this process. A test scripts what that program answers.

use std::ffi::OsString;
use std::path::Path;

use saw_cli::standin::found_programs::real_saw;
use saw_cli::standin::run_with;
use saw_cli::standin::saw::Saw;
use saw_platform::programs::attached::{exit_with, output_read, waited};
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;

/// The saw program a test scripted.
struct ScriptedSaw;

impl Saw for ScriptedSaw {
    fn govern(&self, line: &[OsString]) -> Option<(Option<i32>, Value)> {
        let (code, stdout) = output_read(&real_saw()?, line).ok()?;
        Some((code, loads(String::from_utf8_lossy(&stdout).trim()).unwrap_or(Value::Null)))
    }

    fn scan(&self, folder: &Path) {
        if let Some(saw) = real_saw() {
            let _ = waited(&saw, &[OsString::from("scan"), folder.into(), OsString::from("--no-stream")], &[]);
        }
    }

    fn ask_to_keep_settings(&self, folder: &Path) -> bool {
        let line = [OsString::from("govern"), "trust".into(), "--repo".into(), folder.into()];
        real_saw().is_some_and(|saw| waited(&saw, &line, &["SAW_GOVERN_DECISION"]).is_ok_and(|code| code == Some(0)))
    }
}

fn main() {
    exit_with(run_with(&ScriptedSaw))
}
