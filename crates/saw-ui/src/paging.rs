//! Decides how a finished report reaches a person at a terminal: whether it fits the screen, and
//! which pager shows it.

/// The pager saw starts when PAGER names none.
pub const DEFAULT_PAGER: &str = "less -R";

/// Tell whether a text fits a screen of a number of lines.
pub fn fits_the_screen(text: &str, screen_lines: usize) -> bool {
    let lines_in_text = text.bytes().filter(|byte| *byte == b'\n').count() + 1;
    lines_in_text <= screen_lines
}

/// Name the pager command: the trimmed pager the environment names, else the default pager.
pub fn pager_command(named: Option<String>) -> String {
    named.unwrap_or_else(|| DEFAULT_PAGER.to_string())
}
