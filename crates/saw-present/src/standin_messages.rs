//! What saw's git stand-in prints: why a command did not run, what saw said about an update, the
//! questions it asks the person at a terminal, and how to keep a folder's own git settings.

/// The most programs a line about a folder's settings names.
const PROGRAMS_SHOWN: usize = 4;

/// Say the real program was not found.
pub fn real_program_not_found(tool: &str) -> String {
    format!("saw: could not find the real {tool}")
}

/// Say a program named on PATH was not found.
pub fn program_not_found(name: &str) -> String {
    format!("saw: {name} not found")
}

/// Say the real program could not start.
pub fn could_not_run(program: &str, error: &str) -> String {
    format!("saw: could not run {program}: {error}")
}

/// Say a setting names a program by a path that is not a full one, and where saw looks instead.
pub fn not_a_full_path(setting: &str, program: &str) -> String {
    format!("saw: {setting} is not a full path and was not used; looking for {program} on PATH instead.")
}

/// Say the command could not be checked and did not run.
pub fn could_not_be_checked(tool: &str) -> String {
    format!("saw: this command could not be checked; the folder is unchanged; {tool} did not run.")
}

/// Say the update could not be checked and did not run.
pub fn update_cannot_be_checked(tool: &str) -> String {
    format!("saw: this update cannot be checked; the folder is unchanged; {tool} did not run.")
}

/// Say git ran without the folder's own settings, and how to keep them.
pub fn ran_without_the_settings(names: &[String], trust: &str) -> String {
    format!("saw: this folder's git settings run {}. git ran without them. To keep them for this folder, run: {trust}", named_briefly(names))
}

/// Give the command that keeps a folder's settings: plain inside the folder, else naming it.
pub fn trust_command(folder: Option<&str>) -> String {
    match folder {
        None => "saw govern trust".to_string(),
        Some(folder) => format!("saw govern trust --repo {}", shell_word(folder)),
    }
}

/// Name the first few programs and how many more there are.
pub fn named_briefly(names: &[String]) -> String {
    let shown = names.iter().take(PROGRAMS_SHOWN).cloned().collect::<Vec<_>>().join(", ");
    match names.len().saturating_sub(PROGRAMS_SHOWN) {
        0 => shown,
        more => format!("{shown} and {more} more"),
    }
}

/// Say why saw did not bring the update in: it checked it, or could not.
pub fn why_not_brought_in(reason: &str, checked: bool) -> String {
    if checked {
        format!("saw: checked this update: {reason}.")
    } else {
        format!("saw: this update cannot be checked: {reason}.")
    }
}

/// Write one of the steps saw names on a line of its own.
pub fn next_step(text: &str) -> String {
    format!("  - {text}")
}

/// Say saw held the update and left the folder unchanged.
pub fn held(verdict: &str) -> String {
    format!("saw: held this update ({verdict}); the folder is unchanged.")
}

/// Say the folder was left unchanged and the command did not run.
pub fn left_unchanged(tool: &str) -> String {
    format!("saw: left the folder unchanged; {tool} did not run.")
}

/// Say the folder was left unchanged, and how to run the command as typed.
pub fn left_unchanged_until_decided(tool: &str) -> String {
    format!("saw: left the folder unchanged; {tool} did not run. To run it as typed, answer yes in a terminal, or set SAW_GOVERN_DECISION=run-as-typed.")
}

/// Say the folder was left unchanged, and that only a person at a terminal runs it as typed.
pub fn left_unchanged_until_answered(tool: &str) -> String {
    format!("saw: left the folder unchanged; {tool} did not run. To run it as typed, answer yes in a terminal.")
}

/// Say why the update was not written.
pub fn not_written(reason: Option<&str>, tool: &str) -> String {
    let reason = reason.unwrap_or("the update could not be written into the open folder, and the folder may have changed; check it with git status");
    format!("saw: {reason}; {tool} did not run.")
}

/// Ask whether to run the command as typed, saying when it will not be checked first.
pub fn run_as_typed_question(said: &str, command: &str, checked: bool) -> String {
    let unchecked = if checked { "" } else { " It will not be checked first." };
    format!("{said}\nRun `{command}` as typed anyway?{unchecked} [y/N] ")
}

/// Say letting a held update in is not in this build yet.
pub fn let_in_not_available(tool: &str) -> String {
    format!("saw: letting a held update in is not available in this build yet; {tool} did not run.")
}

/// Say asking the editor is not in this build yet.
pub fn editor_questions_not_available() -> String {
    "saw: asking the editor is not available in this build yet.".to_string()
}

/// Say placing the stand-in is not in this build yet.
pub fn placing_not_available() -> String {
    "saw govern: placing the stand-in is not available in this build yet; nothing changed.".to_string()
}

/// Quote a word for a POSIX shell, a word of plain characters left unquoted.
pub fn shell_word(word: &str) -> String {
    let literal = !word.is_empty() && word.chars().all(|c| c.is_ascii_alphanumeric() || "_+:,./-@".contains(c));
    if literal {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}
