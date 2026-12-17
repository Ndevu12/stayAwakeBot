//! The lines for the hooks folders saw's hooks were not put in, and for saw's hook files left
//! unrewritten in a folder saw does not write, one line for each folder.

use std::path::PathBuf;

use saw_platform::sandbox::paths::real_path;

use super::lines::{DIM, WARN};
use super::{Action, HOOKS_FOLDER_REFUSED, NOT_REWRITTEN};
use crate::hook_posture::HookAccount;

/// Say why each refused folder git runs every repository's hooks from was refused, counting saw's
/// hook files left unrewritten there, and count those left in every other folder.
pub fn folder_lines(account: &HookAccount<'_>, actions: &[Action], again: &str) -> Vec<(String, &'static str)> {
    let mut left_in: Vec<(PathBuf, Vec<&Action>)> = Vec::new();
    for action in actions.iter().filter(|action| action.kind == NOT_REWRITTEN) {
        let folder = real_path(action.path.parent().unwrap_or(&action.path));
        match left_in.iter_mut().find(|(known, _)| *known == folder) {
            Some((_, group)) => group.push(action),
            None => left_in.push((folder, vec![action])),
        }
    }
    let mut said = Vec::new();
    for action in actions.iter().filter(|action| action.kind == HOOKS_FOLDER_REFUSED) {
        let folder = real_path(&action.path);
        let there = left_in.iter().position(|(known, _)| *known == folder).map_or(0, |at| left_in.remove(at).1.len());
        let also = if there > 0 { format!(" {there} of saw's hook file(s) there were not rewritten. Correct that, then run `{again}`.") } else { String::new() };
        let line = format!("saw's hooks were not put in {}, the folder git runs every repository's hooks from: it {}.{also}", account.shown(&action.path), action.reason);
        said.push((line, if there > 0 { WARN } else { DIM }));
    }
    for (_, group) in left_in {
        let first = group[0];
        let folder = account.shown(first.path.parent().unwrap_or(&first.path));
        let line = format!("{} of saw's hook file(s) in {folder} were not rewritten: it {}. Correct that, then run `{again}`.", group.len(), first.reason);
        said.push((line, WARN));
    }
    said
}
