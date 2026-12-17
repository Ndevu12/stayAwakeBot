//! What `saw govern let-in` says while it runs a held command again.

/// Say no update is held for review in a repository.
pub fn nothing_held(repository: &str) -> String {
    format!("saw: no update is held for review in {repository}.")
}

/// Say the held command cannot be let in, and that saw dropped it.
pub fn held_command_dropped(why: &str) -> String {
    format!("saw: the held command cannot be let in: {why}; saw dropped it and nothing ran.")
}

/// Say letting in needs a person at a terminal.
pub fn needs_a_terminal() -> &'static str {
    "saw: saw govern let-in needs a person at a terminal; nothing ran."
}

/// Say saw checks the held command again, each word quoted for a shell.
pub fn checking_again(command: &[String]) -> String {
    format!("saw: checking again: {}", command.iter().map(|word| shell_quoted(word)).collect::<Vec<_>>().join(" "))
}

/// Say the held command could not run in its folder.
pub fn could_not_run_in(folder: &str, error: &str) -> String {
    format!("saw: it could not run in {folder}: {error}; nothing ran.")
}

/// Quote a word for a POSIX shell, a word of plain characters left unquoted.
fn shell_quoted(word: &str) -> String {
    let literal = !word.is_empty() && word.chars().all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c));
    if literal {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', "'\"'\"'"))
    }
}
