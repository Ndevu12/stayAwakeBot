//! What the stand-in says while it asks the editor that named a questions folder.

/// Say a questions folder is not used, and why.
pub fn not_using_the_questions_folder(folder: &str, why: &str) -> String {
    format!("saw: not using the questions folder {folder}: {why}.")
}

/// Say the editor could not be asked.
pub fn could_not_ask_the_editor(error: &str) -> String {
    format!("saw: could not ask the editor: {error}.")
}

/// Say saw asked the editor and how long it waits for the answer.
pub fn asked_the_editor(seconds: u64) -> String {
    format!("saw: asked the editor; waiting up to {seconds} seconds for its answer.")
}

/// Say the editor's answer does not count, and why.
pub fn answer_does_not_count(why: &str) -> String {
    format!("saw: the editor's answer does not count: {why}.")
}

/// Say the editor did not answer in time.
pub fn no_answer_in_time() -> &'static str {
    "saw: the editor did not answer in time."
}

/// Say the waiting time named is not a number of seconds, and how long saw waits instead.
pub fn wait_is_not_seconds(variable: &str, seconds: u64) -> String {
    format!("saw: {variable} is not a number of seconds; waiting {seconds}.")
}
