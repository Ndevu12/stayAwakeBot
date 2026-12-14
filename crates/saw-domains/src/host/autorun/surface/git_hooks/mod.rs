//! The git hooks git runs on this account through saw's template mechanism, read as autorun entries.

mod hook_files;
mod parse;
mod saw_hooks;
mod support;
mod support_kind;

use std::path::{Path, PathBuf};

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::PatternError;

use super::super::entry::AutorunEntry;

pub use hook_files::{executable_hook_files, is_hook_of, runs_as_hook, support_files, unread_text, MAX_SUPPORT_FILES};
pub use parse::parse_git_hook;
pub use saw_hooks::SawHooks;
pub use support::{shell_run_names, support_text, Support, MAX_DIGEST_TOTAL, MAX_SUPPORT_FILE, MAX_SUPPORT_TOTAL};
pub use support_kind::{digest_file, read_head, support_kind, SupportKind, HEAD_BYTES, MAX_DIGEST_FILE};

/// Read every hook git runs from each hooks folder, with what the folder's support files
/// contribute. Takes the folders, whether a folder's executable bits mean anything (git's answer),
/// and the list of places that could not be read. Returns the entries in folder then name order, or
/// why a search stopped.
pub fn git_hook_entries(dirs: &[PathBuf], exec_bit_meaningful: &dyn Fn(&Path) -> bool, unread: &mut Vec<SurrogateText>) -> Result<Vec<AutorunEntry>, PatternError> {
    let mut entries = Vec::new();
    for folder in dirs {
        let hooks = executable_hook_files(folder, unread);
        let support = if hooks.is_empty() { Support::default() } else { support_text(folder, exec_bit_meaningful, unread)? };
        for hook in hooks {
            entries.extend(parse_git_hook(&hook, &support, unread)?);
        }
    }
    Ok(entries)
}
