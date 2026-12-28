//! Reads which payloads git's index and the current commit hold that the files on disk do not show,
//! and takes confirmed content out of the operator's staged changes.

use std::collections::{BTreeSet, HashMap};
use std::io::ErrorKind;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use saw_engine::examiner::content::{BINARY_SNIFF_BYTES, SOURCE_WINDOW_OVERLAP, TRUNCATION_MARKER};
use saw_git::working_tree::index_lock::rewrite_index;
use saw_git::working_tree::left_out::LeftOut;
use saw_git::working_tree::saved_branch::head_commit;
use saw_git::working_tree::listed_entries::{Entries, git_dir, has_head, head_entries, index_entries, index_listing, is_repository, path_key, records};
use saw_platform::files::{Follow, each_window, open_regular, path_of_text, path_text, with_every_folder_there, with_its_folder_there};
use saw_platform::files::presence::is_link;
use saw_utils::encodings::surrogate_escape::{decoded, encoded};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::stored_content::StoredContent;
use crate::remediation::oracle::{ContentJudge, could_not_judge};
use crate::remediation::preserve::{Checkout, uncommitted};

/// The most bytes of a file behind a link judged at once, a larger file in overlapping parts, each after the file's first bytes.
const LARGEST_JUDGED_AT_ONCE: usize = 8 * 1024 * 1024;

/// A staged `(mode, object, stage)` record.
type StagedRecord = (String, String, String);

/// Tell whether the path exists on disk, a dangling link included.
pub(super) fn lexists(repo: &Path, path: &SurrogateText) -> bool {
    path_of_text(path).is_some_and(|relative| std::fs::symlink_metadata(with_its_folder_there(&repo.join(relative))).is_ok())
}

/// Tell whether the disk holds nothing at the path, not for one it could not look at.
pub(super) fn is_absent(repo: &Path, path: &SurrogateText) -> bool {
    path_of_text(path).is_some_and(|relative| std::fs::symlink_metadata(with_its_folder_there(&repo.join(relative))).is_err_and(|error| matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)))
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
pub fn index_payloads(checkout: &Checkout<'_>, committed_content: &StoredContent<'_>, staged_content: &StoredContent<'_>) -> (Vec<SurrogateText>, Vec<SurrogateText>, String) {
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
        let held: Vec<Option<bool>> = tree[path].iter().map(|entry| committed_content.confirms(path, entry)).collect();
        if held.contains(&Some(true)) {
            committed.push(path.clone());
        }
        unreadable = unreadable || held.contains(&None);
    }
    for (path, staged) in &index {
        let at_head = tree.get(path);
        let verdicts: Vec<Option<bool>> =
            staged.iter().filter(|entry| !at_head.is_some_and(|held| held.contains(entry))).map(|entry| staged_content.confirms(path, entry)).collect();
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

/// Which of some paths HEAD holds a payload at, or could not be read at.
pub(super) fn committed_payloads_among<'p>(checkout: &Checkout<'_>, stored: &StoredContent<'_>, paths: impl Iterator<Item = &'p SurrogateText>) -> Vec<SurrogateText> {
    let mut paths = paths.peekable();
    let tree = if paths.peek().is_some() { head_entries(checkout.git, checkout.repo).unwrap_or_default() } else { Entries::new() };
    paths.filter(|path| tree.get(*path).into_iter().flatten().any(|entry| stored.confirms(path, entry) != Some(false))).cloned().collect()
}

/// The tracked paths read through a linked folder that carry a payload there, and the links whose files could not be judged.
pub fn payloads_behind_links(checkout: &Checkout<'_>, judge: &dyn ContentJudge) -> (Vec<SurrogateText>, Vec<SurrogateText>) {
    let repo = checkout.repo;
    let listed = [index_entries(checkout.git, repo), head_entries(checkout.git, repo)];
    let tracked: BTreeSet<SurrogateText> = listed.into_iter().flatten().flat_map(Entries::into_keys).collect();
    let mut links: HashMap<PathBuf, Option<PathBuf>> = HashMap::new();
    let (mut carrying, mut unjudged) = (Vec::new(), BTreeSet::new());
    for path in tracked {
        let Some(relative) = path_of_text(&path) else { continue };
        let folder = relative.parent().unwrap_or(Path::new("")).to_path_buf();
        let Some(link) = links.entry(folder).or_insert_with(|| link_on_the_way(repo, &relative)) else { continue };
        match carries_where_it_leads(&repo.join(&relative), &path.with_surrogates_replaced(), judge) {
            Some(true) => carrying.push(path),
            Some(false) => {}
            None => {
                unjudged.insert(path_text(link));
            }
        }
    }
    (carrying, unjudged.into_iter().collect())
}

/// Name the first folder on the way to a path that is a link.
fn link_on_the_way(root: &Path, relative: &Path) -> Option<PathBuf> {
    let folders: Vec<&Path> = relative.ancestors().skip(1).filter(|folder| !folder.as_os_str().is_empty()).collect();
    folders.into_iter().rev().find(|folder| is_link(&root.join(folder))).map(Path::to_path_buf)
}

/// Tell whether the file a path leads to through its links carries a payload, None when it could not be judged.
pub(super) fn carries_where_it_leads(place: &Path, path: &str, judge: &dyn ContentJudge) -> Option<bool> {
    let confirms = |content: &[u8], is_link: bool| {
        let verdict = judge.confirms(content, path, is_link);
        (!could_not_judge(verdict.as_deref())).then_some(verdict.is_some())
    };
    if let Ok(target) = std::fs::read_link(with_its_folder_there(place))
        && confirms(target.as_os_str().as_encoded_bytes(), true)?
    {
        return Some(true);
    }
    let place = &with_every_folder_there(place);
    if std::fs::metadata(place).is_ok_and(|found| !found.is_file()) {
        return Some(false);
    }
    let (mut file, size) = match open_regular(place, Follow::Links, None) {
        Ok(opened) => opened,
        Err(error) => return error.leads_to_no_file().then_some(false),
    };
    let (mut carries, mut first_bytes) = (Some(false), Vec::new());
    let read = each_window(&mut file, size, LARGEST_JUDGED_AT_ONCE, SOURCE_WINDOW_OVERLAP, &mut |part| {
        if first_bytes.is_empty() {
            first_bytes = part.bytes[..part.bytes.len().min(BINARY_SNIFF_BYTES)].to_vec();
            carries = confirms(&part.bytes, false);
        } else {
            carries = confirms(&[&first_bytes, TRUNCATION_MARKER, &part.bytes].concat(), false);
        }
        if carries == Some(false) { ControlFlow::Continue(()) } else { ControlFlow::Break(()) }
    });
    if read.is_ok() || carries == Some(true) { carries } else { None }
}

/// Take confirmed content out of the staged changes, a conflict losing only its confirmed stages, and
/// give the paths taken out and whether the index could not be rewritten. A path left out of the folder before stays left out.
pub fn unstage_confirmed(checkout: &Checkout<'_>, paths: &[SurrogateText], stored: &StoredContent<'_>, left_out_before: &LeftOut) -> (Vec<SurrogateText>, bool) {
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
    if place.is_empty() || !rewrite_index(git, checkout.scratch, repo, Path::new(&place), feed, left_out_before) {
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
