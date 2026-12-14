//! Reads a systemd user unit or timer into an autorun entry: the program its `ExecStart` runs, every command
//! line it executes, and the triggers that re-run it.

use std::path::Path;
use std::sync::LazyLock;

use saw_utils::characters::is_space;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::{Pattern, PatternError};
use saw_utils::program_text::decoded_text;

use super::listing::regular_bytes;

use crate::host::autorun::entry::{AutorunEntry, SYSTEMD_USER};

static EXEC_START: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"(?m)^\s*ExecStart\s*=\s*(.*)$"));
static EXEC_DIRECTIVE: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"(?m)^\s*Exec[A-Za-z]*\s*=\s*(.*)$"));
static CONTINUATION: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"\\\s*\n\s*"));
static TIMER_KEY: LazyLock<Result<Pattern, PatternError>> =
    LazyLock::new(|| Pattern::new(r"(?m)^\s*(OnUnitActiveSec|OnCalendar|OnBootSec|OnUnitInactiveSec)\s*=\s*(.*)$"));
static WANTED_BY: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"(?m)^\s*WantedBy\s*="));

const MODIFIERS: [char; 5] = ['-', '@', '!', '+', ':'];
const TIMER_VALUE_SHOWN: usize = 32;

fn compiled(pattern: &'static LazyLock<Result<Pattern, PatternError>>) -> Result<&'static Pattern, PatternError> {
    pattern.as_ref().map_err(Clone::clone)
}

/// Strip the modifier characters systemd allows before the program, leaving the real command
/// line. Takes the directive's value. Returns the command line.
pub fn without_modifiers(line: &str) -> &str {
    let mut line = line.trim_matches(is_space);
    while line.starts_with(MODIFIERS) {
        line = line[1..].trim_start_matches(is_space);
    }
    line
}

/// List every command line a unit executes, backslash continuations joined first. A directive
/// split across lines is read whole. Takes the unit's text. Returns the lines, or why a search
/// stopped.
pub fn unit_shell_lines(text: &str) -> Result<Vec<String>, PatternError> {
    let joined = compiled(&CONTINUATION)?.replace_all(text, &mut |_| " ".to_string())?;
    let mut lines = Vec::new();
    for found in compiled(&EXEC_DIRECTIVE)?.find_all(&joined)? {
        let line = without_modifiers(found.group(1).unwrap_or(""));
        if !line.is_empty() {
            lines.push(line.to_string());
        }
    }
    Ok(lines)
}

/// Read one unit file into an entry. Takes its path. Returns the entry, None for an
/// unreadable file, or why a search stopped.
pub fn unit_entry(path: &Path) -> Result<Option<AutorunEntry>, PatternError> {
    let Some(bytes) = regular_bytes(path) else {
        return Ok(None);
    };
    let text = decoded_text(&bytes);
    let mut entry = AutorunEntry::new(SYSTEMD_USER, path);
    if let Some(found) = compiled(&EXEC_START)?.search(&text)? {
        entry.argv = without_modifiers(found.group(1).unwrap_or("")).split(is_space).filter(|word| !word.is_empty()).map(str::to_string).collect();
    }
    let is_timer = path.file_name().is_some_and(|name| name.to_string_lossy().ends_with(".timer"));
    if is_timer || compiled(&TIMER_KEY)?.is_match(&text)? {
        for found in compiled(&TIMER_KEY)?.find_all(&text)? {
            let value: String = found.group(2).unwrap_or("").trim_matches(is_space).chars().take(TIMER_VALUE_SHOWN).collect();
            entry.persistence.push(SurrogateText::from(format!("timer:{}={value}", found.group(1).unwrap_or(""))));
        }
    }
    if compiled(&WANTED_BY)?.is_match(&text)? {
        entry.persistence.push(SurrogateText::from("enabled".to_string()));
    }
    entry.shell_lines = unit_shell_lines(&text)?;
    entry.body = text;
    entry.argv_is_exact = false;
    Ok(Some(entry))
}
