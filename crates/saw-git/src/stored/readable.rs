//! Asks whether a repository holds the objects it names, and whether git can read back each object a
//! walk collected.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use saw_utils::program_text::{decoded_text, split_lines, stripped, words};

use crate::calls::{CAT_FILE_BATCH_CHECK, CONFIG_MATCHING};
use crate::own_view::OwnView;
use crate::stored::by_path::StoredEntry;

const FETCHES_ON_DEMAND: &str = r"^(remote\..*\.promisor|extensions\.partialclone)$";

/// Ask whether a repository holds the objects it names. Takes the view. Returns False when it would
/// reach a remote for them, or when the question could not be answered.
pub fn holds_its_objects(view: &OwnView) -> bool {
    let named = view.run(CONFIG_MATCHING.with(&[FETCHES_ON_DEMAND]), &BTreeMap::new());
    named.is_some_and(|done| stripped(&decoded_text(&done.stdout)).is_empty())
}

/// Ask whether every object a walk collected can be read back. Takes the view and what it
/// collected. Returns True when git answered for all of them.
pub fn all_readable(view: &OwnView, at_path: &[(String, Vec<StoredEntry>)]) -> bool {
    let wanted: BTreeSet<&str> = at_path.iter().flat_map(|(_, entries)| entries.iter().map(|(sha, _)| sha.as_str())).collect();
    if wanted.is_empty() {
        return true;
    }
    let asked: Vec<&str> = wanted.iter().copied().collect();
    let Some(answered) = view.fed(CAT_FILE_BATCH_CHECK.call(), asked.join("\n").into_bytes()) else { return false };
    let text = String::from_utf8_lossy(&answered);
    let good: HashSet<&str> = split_lines(&text)
        .into_iter()
        .map(words)
        .filter(|parts| parts.len() == 3 && matches!(parts[1], "blob" | "commit"))
        .map(|parts| parts[0])
        .collect();
    wanted.iter().all(|sha| good.contains(sha))
}
