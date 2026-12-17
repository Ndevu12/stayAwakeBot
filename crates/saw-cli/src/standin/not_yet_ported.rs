//! What this build of the stand-in leaves to come: letting a held update in, asking the editor, and
//! placing the stand-in. Each leaves the folder unchanged and says what is missing.

use std::env;

use saw_present::standin_messages::{editor_questions_not_available, let_in_not_available, placing_not_available};
use saw_utils::data_value::Value;

use super::govern::say_why_held;

const QUESTIONS_FOLDER_VARIABLE: &str = "SAW_GOVERN_QUESTIONS";
const NOTHING_CHANGED: i32 = 1;

/// Say why saw held an update and that letting it in is not in this build. Gives the held code.
pub fn let_in_held_update(tool: &str, answer: &Value, held: i32) -> i32 {
    say_why_held(answer);
    eprintln!("{}", let_in_not_available(tool));
    held
}

/// Say asking the editor is not in this build, when an editor named a questions folder.
pub fn ask_the_editor() {
    if env::var_os(QUESTIONS_FOLDER_VARIABLE).is_some_and(|named| !named.is_empty()) {
        eprintln!("{}", editor_questions_not_available());
    }
}

/// Say placing the stand-in is not in this build. Gives the exit code of a placement that changed
/// nothing.
pub fn manage_placement() -> i32 {
    eprintln!("{}", placing_not_available());
    NOTHING_CHANGED
}
