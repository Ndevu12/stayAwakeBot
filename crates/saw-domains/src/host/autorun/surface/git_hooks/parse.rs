//! Reads one hook git runs into an autorun entry.

use std::fs;
use std::path::Path;

use saw_git::hook_scripts::saw_command;
use saw_platform::files::{read_regular, Follow};
use saw_utils::encodings::surrogate_text::{SurrogateText, SurrogateTextBuilder};
use saw_utils::patterns::PatternError;

use super::hook_files::unread_text;
use super::support::{Support, MAX_SUPPORT_FILE};
use crate::host::autorun::entry::{path_key, AutorunEntry, GIT_HOOK};
use crate::host::autorun::grade::{runs_as_shell_text, shell_command_lines, spawned_shell_lines, MAX_SHELL_SCRIPT};

/// Read one hook into an entry: what it runs (saw's command for a hook saw installed, else the hook
/// itself), its text, its shell lines with the support's, and the git event that runs it. A hook too
/// long to read whole is added to the unread list and keeps no shell lines of its own. Takes the
/// hook, its folder's support and the list of places that could not be read. Returns the entry,
/// none for a hook that could not be read, or why a search stopped.
pub fn parse_git_hook(path: &Path, support: &Support, unread: &mut Vec<SurrogateText>) -> Result<Option<AutorunEntry>, PatternError> {
    let raw = fs::metadata(path).is_ok_and(|found| found.is_file()).then(|| read_regular(path, u64::MAX, Follow::Links, None).ok()).flatten();
    let Some(raw) = raw else {
        unread.push(unread_text(path));
        return Ok(None);
    };
    let text = String::from_utf8_lossy(&raw).into_owned();
    let shell = runs_as_shell_text(&text);
    let bound = if shell { MAX_SHELL_SCRIPT } else { MAX_SUPPORT_FILE as usize };
    let too_long = text.chars().count() > bound;
    if too_long {
        unread.push(unread_text(path));
    }
    let argv = saw_command(&text)?.filter(|words| !words.is_empty()).unwrap_or_else(|| vec![path_key(path).with_surrogates_replaced()]);
    let own_lines = match (too_long, shell) {
        (true, _) => Vec::new(),
        (false, true) => shell_command_lines(&text)?,
        (false, false) => spawned_shell_lines(&text)?,
    };
    let mut entry = AutorunEntry::new(GIT_HOOK, path);
    entry.argv = argv;
    entry.shell_lines = support.lines_for(&own_lines)?;
    entry.body = text.clone();
    entry.script = text;
    entry.shared = support.code.clone();
    entry.notes = support.notes.clone();
    let mut event = SurrogateTextBuilder::default();
    event.push_str("git-event:");
    if let Some(name) = path.file_name() {
        event.push_view(path_key(Path::new(name)).view());
    }
    entry.persistence = vec![event.finish()];
    Ok(Some(entry))
}
