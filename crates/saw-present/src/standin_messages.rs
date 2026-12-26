//! What saw's git stand-in prints: why a command did not run, what saw said about an update, the
//! questions it asks the person at a terminal, and how to keep a folder's own git settings.

pub mod destinations;
pub mod editor_questions;
pub mod keeping_settings;
pub mod let_in_command;
pub mod placing;
pub mod users_path;

/// The most programs a line about a folder's settings names.
const PROGRAMS_SHOWN: usize = 4;
/// What `saw govern apply` answers when it leaves the open folder unchanged.
const LEFT_UNCHANGED: [&str; 6] = ["held", "not_brought_in", "state_changed", "nothing_to_apply", "busy", "holding_unusable"];

/// Say the real program was not found.
pub fn real_program_not_found(tool: &str) -> String {
    format!("saw: could not find the real {tool}")
}

/// Say a program ran the command by name again and no other program of that name is on PATH.
pub fn came_back_and_no_other(tool: &str, program: &str) -> String {
    format!("saw: could not find the real {tool}: {program} ran {tool} again, and no other {tool} is on PATH")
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

/// Say a setting names a git stand-in, not the program, and PATH is searched instead.
pub fn names_a_standin(setting: &str, program: &str) -> String {
    format!("saw: {setting} names a stand-in, not {program}, and was not used; looking for {program} on PATH instead.")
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

/// Say git ran without the folder's own settings, whose programs could not be checked.
pub fn ran_without_settings_not_checked() -> &'static str {
    "saw: this folder's git settings start programs that could not be checked. git ran without them."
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

/// Ask for the folder's name before letting in an update saw found infected.
pub fn type_the_folder_name(folder_name: &str) -> String {
    format!("saw recommends leaving the folder unchanged. To let it in anyway, type the folder name ({folder_name}); anything else leaves it unchanged: ")
}

/// Ask whether to let a held update in.
pub fn let_in_question() -> &'static str {
    "Let this update in? [y/N] "
}

/// Say the folder was left unchanged.
pub fn left_the_folder_unchanged() -> &'static str {
    "saw: left the folder unchanged."
}

/// Say saw held the update for review, and the command that reviews it and lets it in.
pub fn held_for_review(let_in_later: &str) -> String {
    format!("saw held this update for review and nothing changed. To review it and let it in: {let_in_later}")
}

/// Say the command that lets the update in after review, with the folder's name for an infected one.
pub fn let_in_after_review(command: &str, typed: bool) -> String {
    format!("saw: after you review it, let it in with: {command}{}", if typed { " --confirm <folder name>" } else { "" })
}

/// Say what became of an update the user let in: in the folder, kept out of an unchanged folder,
/// or not let in for the reason saw gave.
pub fn let_in_result(applied: Option<bool>, outcome: Option<&str>, reason: Option<&str>) -> String {
    match (applied, reason) {
        (Some(true), _) => "saw: let this update in; the folder has it now.".to_string(),
        (Some(false), Some(reason)) if outcome.is_some_and(|named| LEFT_UNCHANGED.contains(&named)) => {
            format!("saw: did not let this update in: {reason}; the folder is unchanged.")
        }
        (Some(false), Some(reason)) => format!("saw: did not let this update in: {reason}."),
        _ => "saw: could not tell whether this update came in, and the folder may have changed; check it with git status.".to_string(),
    }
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
