//! Removes the copies an older `saw fix` kept whose fix is committed, and the folders they leave empty.

use std::fs;
use std::path::Path;

use saw_engine::judge::KeptCopy;

use super::changes::{ROLLBACK_DIR, SAW_DIR};

/// Finds the copies an older `saw fix` kept that the repository's history proves, None when git could not tell.
pub type ProvenCopies<'a> = &'a dyn Fn(&Path) -> Option<Vec<KeptCopy>>;

/// Remove the proven copies whose fix is committed, giving those removed and those that could not be.
pub fn remove_fixed(root: &Path, proven: ProvenCopies<'_>) -> (Vec<String>, Vec<String>) {
    let (mut removed, mut left) = (Vec::new(), Vec::new());
    for copy in proven(root).unwrap_or_default().into_iter().filter(|copy| copy.fix_committed) {
        let shown = copy.path.with_surrogates_replaced();
        let place = root.join(&shown);
        if !passes_through_a_link(root, &place) && fs::remove_file(&place).is_ok() {
            removed.push(shown);
        } else {
            left.push(shown);
        }
    }
    drop_empty_folders(root);
    (removed, left)
}

/// Tell whether a folder between the root and a path is a link.
fn passes_through_a_link(root: &Path, path: &Path) -> bool {
    let Ok(within) = path.strip_prefix(root) else { return true };
    let mut at = root.to_path_buf();
    let parts: Vec<_> = within.components().collect();
    for part in parts.iter().take(parts.len().saturating_sub(1)) {
        at.push(part);
        if fs::symlink_metadata(&at).is_ok_and(|meta| meta.file_type().is_symlink()) {
            return true;
        }
    }
    false
}

/// Remove the rollback folder's empty folders, then it and saw's own folder when empty.
fn drop_empty_folders(root: &Path) {
    let folder = root.join(ROLLBACK_DIR);
    let plain = fs::symlink_metadata(&folder).is_ok_and(|meta| meta.is_dir());
    if passes_through_a_link(root, &folder) || !plain {
        return;
    }
    let mut folders = Vec::new();
    collect_folders(&folder, &mut folders);
    folders.sort_by_key(|path| std::cmp::Reverse(path.as_os_str().len()));
    for empty in folders {
        let _ = fs::remove_dir(empty);
    }
    let _ = fs::remove_dir(root.join(SAW_DIR));
}

fn collect_folders(folder: &Path, found: &mut Vec<std::path::PathBuf>) {
    found.push(folder.to_path_buf());
    let Ok(listed) = fs::read_dir(folder) else { return };
    for item in listed.flatten() {
        if item.file_type().is_ok_and(|kind| kind.is_dir()) {
            collect_folders(&item.path(), found);
        }
    }
}
