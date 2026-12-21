//! Reads which payloads git's index and the current commit hold that the files on disk do not show,
//! and takes confirmed content out of the operator's staged changes.

use std::collections::BTreeSet;
use std::path::Path;

use saw_git::working_tree::index_lock::rewrite_index;
use saw_git::working_tree::saved_branch::head_commit;
use saw_git::working_tree::listed_entries::{Entries, git_dir, has_head, head_entries, index_entries, index_listing, is_repository, path_key, records};
use saw_platform::files::path_of_text;
use saw_utils::encodings::surrogate_escape::{decoded, encoded};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::stored_content::StoredContent;
use crate::remediation::preserve::{Checkout, uncommitted};

/// A staged `(mode, object, stage)` record.
type StagedRecord = (String, String, String);

/// Tell whether the path exists on disk, a dangling link included.
pub(super) fn lexists(repo: &Path, path: &SurrogateText) -> bool {
    path_of_text(path).is_some_and(|relative| std::fs::symlink_metadata(repo.join(relative)).is_ok())
}

/// The current commit's entries when it has one, empty when it has none, None when git failed.
fn head_or_empty(checkout: &Checkout<'_>, head: bool) -> Option<Entries> {
    if head { head_entries(checkout.git, checkout.repo) } else { Some(Entries::new()) }
}

/// Tell whether git's index tracks a path at the version the current commit holds, false when git could not say.
pub fn tracked_as_committed(checkout: &Checkout<'_>, path: &SurrogateText) -> bool {
    let (Some(index), Some(head)) = (index_entries(checkout.git, checkout.repo), head_entries(checkout.git, checkout.repo)) else { return false };
    let staged: Vec<&String> = index.get(path).into_iter().flatten().map(|(_, object)| object).collect();
    let committed: Vec<&String> = head.get(path).into_iter().flatten().map(|(_, object)| object).collect();
    !staged.is_empty() && staged == committed
}

/// The paths whose staged content carries a payload HEAD does not, the paths where HEAD holds a
/// payload the index or the disk differs from, and why the index could not be read, empty when it could.
pub fn index_payloads(checkout: &Checkout<'_>, stored: &StoredContent<'_>) -> (Vec<SurrogateText>, Vec<SurrogateText>, String) {
    let (Some(repository), Some(head)) = (is_repository(checkout.git, checkout.repo), has_head(checkout.git, checkout.repo)) else {
        return (Vec::new(), Vec::new(), "git could not run".to_string());
    };
    if !repository {
        return (Vec::new(), Vec::new(), String::new());
    }
    let index = index_entries(checkout.git, checkout.repo);
    let tree = head_or_empty(checkout, head);
    let differs = uncommitted(checkout).ok();
    let (Some(index), Some(tree), Some(differs)) = (index, tree, differs) else {
        return (Vec::new(), Vec::new(), "the index or the current commit could not be read".to_string());
    };
    let changed: BTreeSet<SurrogateText> = differs.iter().map(|path| decoded(path)).collect();
    let (mut found, mut committed, mut unreadable) = (Vec::new(), Vec::new(), false);
    for path in changed.iter().filter(|path| tree.contains_key(*path)) {
        let held: Vec<Option<bool>> = tree[path].iter().map(|entry| stored.confirms(path, entry)).collect();
        if held.contains(&Some(true)) {
            committed.push(path.clone());
        }
        unreadable = unreadable || held.contains(&None);
    }
    for (path, staged) in &index {
        let at_head = tree.get(path);
        let verdicts: Vec<Option<bool>> =
            staged.iter().filter(|entry| !at_head.is_some_and(|held| held.contains(entry))).map(|entry| stored.confirms(path, entry)).collect();
        if verdicts.contains(&Some(true)) {
            found.push(path.clone());
        } else if verdicts.contains(&None) {
            unreadable = true;
        }
    }
    found.sort();
    committed.sort();
    (found, committed, if unreadable { "a staged file could not be read".to_string() } else { String::new() })
}

/// The paths HEAD holds a payload at, or could not be read at, that are no longer on disk and not yet accounted for.
pub fn removed_committed_payloads(checkout: &Checkout<'_>, stored: &StoredContent<'_>, known: &BTreeSet<SurrogateText>) -> Vec<SurrogateText> {
    if has_head(checkout.git, checkout.repo) != Some(true) {
        return Vec::new();
    }
    let tree = head_entries(checkout.git, checkout.repo).unwrap_or_default();
    tree.iter()
        .filter(|(path, held)| {
            !known.contains(*path) && !lexists(checkout.repo, path) && held.iter().any(|entry| stored.confirms(path, entry) != Some(false))
        })
        .map(|(path, _)| path.clone())
        .collect()
}

/// Take confirmed content out of the staged changes, a conflict losing only its confirmed stages, and
/// give the paths taken out and whether the index could not be rewritten.
pub fn unstage_confirmed(checkout: &Checkout<'_>, paths: &[SurrogateText], stored: &StoredContent<'_>) -> (Vec<SurrogateText>, bool) {
    if paths.is_empty() {
        return (Vec::new(), false);
    }
    let (git, repo) = (checkout.git, checkout.repo);
    let key = path_key(git, repo);
    let wanted: BTreeSet<SurrogateText> = paths.iter().map(&key).collect();
    let listed = index_listing(git, repo);
    let head = if has_head(git, repo) == Some(true) { head_entries(git, repo) } else { Some(Entries::new()) };
    let (Some(listed), Some(head)) = (listed, head) else { return (Vec::new(), true) };
    let mut staged: Vec<(SurrogateText, Vec<StagedRecord>)> = Vec::new();
    for (meta, path) in records(&listed) {
        let fields: Vec<&str> = meta.split_whitespace().collect();
        if !path.view().is_empty() && fields.len() == 3 && wanted.contains(&key(&path)) {
            let entry = (fields[0].to_string(), fields[1].to_string(), fields[2].to_string());
            match staged.iter_mut().find(|(known, _)| *known == path) {
                Some((_, found)) => found.push(entry),
                None => staged.push((path, vec![entry])),
            }
        }
    }
    let zero = "0".repeat(match head_commit(git, repo).len() { 0 => 40, length => length });
    let (mut lines, mut taken) = (Vec::new(), Vec::new());
    for (path, found) in &staged {
        let confirmed: Vec<&StagedRecord> =
            found.iter().filter(|(mode, object, _)| stored.confirms(path, &(mode.clone(), object.clone())) != Some(false)).collect();
        let committed = head.get(path).cloned().unwrap_or_default();
        let staged_once = found.iter().all(|(_, _, stage)| stage == "0");
        let first = (found[0].0.clone(), found[0].1.clone());
        if confirmed.is_empty() || (!committed.is_empty() && staged_once && committed.contains(&first)) {
            continue;
        }
        let Some(stored_path) = encoded(path) else { continue };
        let line = |meta: String| [meta.into_bytes(), b"\t".to_vec(), stored_path.clone()].concat();
        lines.push(line(format!("0 {zero}")));
        if staged_once {
            if let Some(clean) = committed.first().filter(|entry| stored.confirms(path, entry) == Some(false)) {
                lines.push(line(format!("{} {}", clean.0, clean.1)));
            }
        } else {
            lines.extend(found.iter().filter(|entry| !confirmed.contains(entry)).map(|(mode, object, stage)| line(format!("{mode} {object} {stage}"))));
        }
        taken.push(path.clone());
    }
    if lines.is_empty() {
        return (Vec::new(), false);
    }
    let mut feed = lines.join(&0u8);
    feed.push(0);
    let place = git_dir(git, repo);
    if place.is_empty() || !rewrite_index(git, checkout.scratch, repo, Path::new(&place), feed) {
        return (Vec::new(), true);
    }
    (taken, false)
}

/// Which paths git's index still holds with confirmed content HEAD does not, and why git could not be asked, empty when it could.
pub fn still_staged(checkout: &Checkout<'_>, paths: &[SurrogateText], stored: &StoredContent<'_>) -> (Vec<SurrogateText>, String) {
    if paths.is_empty() {
        return (Vec::new(), String::new());
    }
    let (git, repo) = (checkout.git, checkout.repo);
    let Some(head_exists) = has_head(git, repo) else { return (Vec::new(), "git could not run".to_string()) };
    let key = path_key(git, repo);
    let (Some(index), Some(head)) = (index_entries(git, repo), head_or_empty(checkout, head_exists)) else {
        return (Vec::new(), "the index or the current commit could not be read".to_string());
    };
    let held: BTreeSet<SurrogateText> = index
        .iter()
        .filter(|(path, staged)| {
            staged.iter().any(|entry| !head.get(*path).is_some_and(|at| at.contains(entry)) && stored.confirms(path, entry) != Some(false))
        })
        .map(|(path, _)| key(path))
        .collect();
    (paths.iter().filter(|path| held.contains(&key(path))).cloned().collect(), String::new())
}
