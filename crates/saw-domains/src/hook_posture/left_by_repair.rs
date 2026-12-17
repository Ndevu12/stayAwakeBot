//! Finds the hooks folders `saw hook repair` does not write, and says why, in the sentence the report
//! shows for each.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use saw_git::hook_folders::{answers_inside_a_repository, inside_a_git_directory};
use saw_platform::files::same_place;

use super::account::HookAccount;

/// The reason found for each hooks folder, None where repair writes it.
pub type Reasons = BTreeMap<PathBuf, Option<&'static str>>;

/// List the files whose hooks folder `saw hook repair` does not write, judging each folder once.
pub fn left_by_repair(account: &HookAccount<'_>, paths: &[PathBuf], reasons: &mut Reasons) -> Vec<PathBuf> {
    let unjudged: BTreeSet<PathBuf> = paths.iter().map(|path| parent_of(path)).filter(|folder| !reasons.contains_key(folder)).collect();
    let templates = if unjudged.is_empty() { Vec::new() } else { template_hooks_folders(account) };
    for folder in unjudged {
        let reason = why_saw_does_not_write(account, &folder, &templates);
        reasons.insert(folder, reason);
    }
    paths.iter().filter(|path| reasons.get(&parent_of(path)).copied().flatten().is_some()).cloned().collect()
}

/// Group the files repair does not write by hooks folder: each folder with how many it holds and
/// whether any is not what saw installs.
pub fn folders_repair_does_not_write(dead: &[PathBuf], altered: &[PathBuf]) -> Vec<(PathBuf, usize, bool)> {
    let all: Vec<&PathBuf> = dead.iter().chain(altered).collect();
    let folders: BTreeSet<PathBuf> = all.iter().map(|path| parent_of(path)).collect();
    folders
        .into_iter()
        .map(|folder| {
            let count = all.iter().filter(|path| parent_of(path) == folder).collect::<BTreeSet<_>>().len();
            let changed = altered.iter().any(|path| parent_of(path) == folder);
            (folder, count, changed)
        })
        .collect()
}

/// Write the sentence for saw's hook files in a folder repair does not write.
pub fn not_written(place: &str, count: usize, changed: bool, reason: &str, fix_in_words: &str) -> String {
    let audit = if changed { " — see `saw audit`" } else { "" };
    format!(
        "{count} of saw's hook file(s) {place} are not what saw installs{audit}, and saw does not write there: it {reason}. Correct that, then run {fix_in_words}."
    )
}

fn parent_of(path: &Path) -> PathBuf {
    path.parent().map(Path::to_path_buf).unwrap_or_default()
}

/// List the template hooks folders repair puts saw's hooks back in: saw's own, the recorded one and the
/// one git gives new clones.
pub fn template_hooks_folders(account: &HookAccount<'_>) -> Vec<PathBuf> {
    let mut folders = vec![account.saws_hooks_folder()];
    folders.extend(account.installed_into());
    folders.extend(account.configured_template().filter(|folder| folder.is_absolute()).map(|folder| folder.join("hooks")));
    folders
}

/// Say why `saw hook repair` does not write saw's hooks in a hooks folder, none where it rewrites
/// them, given the template hooks folders.
pub fn why_saw_does_not_write(account: &HookAccount<'_>, folder: &Path, templates: &[PathBuf]) -> Option<&'static str> {
    if is_link(folder) || is_link(&parent_of(folder)) {
        return Some("is a link");
    }
    if templates.iter().any(|template| same_place(folder, template)) {
        return None;
    }
    if account.inside_what_saw_keeps(folder) {
        return Some("lies inside a folder saw keeps for itself");
    }
    let asked = if folder.is_dir() { folder.to_path_buf() } else { parent_of(folder) };
    if inside_a_git_directory(account.git, &asked) {
        return None;
    }
    hooks_folder_problem(account, folder)
}

fn is_link(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_symlink())
}

/// Say why saw may not put its hooks in a folder, or None for an absolute, real folder of the
/// operator's, writable by the operator alone and outside any git working tree.
fn hooks_folder_problem(account: &HookAccount<'_>, folder: &Path) -> Option<&'static str> {
    if !folder.is_absolute() {
        return Some("is not an absolute path");
    }
    let Ok(found) = std::fs::symlink_metadata(folder) else { return Some("does not exist") };
    if found.file_type().is_symlink() {
        return Some("is a link");
    }
    if !found.is_dir() {
        return Some("is not a folder");
    }
    if let Some(problem) = ownership_problem(&found) {
        return Some(problem);
    }
    if folder.ancestors().any(|above| std::fs::symlink_metadata(above.join(".git")).is_ok()) {
        return Some("lies inside a git working tree");
    }
    if answers_inside_a_repository(account.git, folder) {
        return Some("lies inside a git repository");
    }
    None
}

#[cfg(unix)]
fn ownership_problem(found: &std::fs::Metadata) -> Option<&'static str> {
    use std::os::unix::fs::MetadataExt;
    if found.uid() != saw_platform::account::effective_user_id() {
        return Some("is not yours");
    }
    (found.mode() & 0o022 != 0).then_some("can be written by others")
}

#[cfg(not(unix))]
fn ownership_problem(found: &std::fs::Metadata) -> Option<&'static str> {
    (!found.permissions().readonly()).then_some("can be written by others")
}
