//! Finds a changed path whose place on disk another tracked name holds, with that name's own stored text.

use std::collections::BTreeMap;
use std::fs;

use saw_git::working_tree::listed_entries::{Entries, blob, index_entries};
use saw_platform::files::{Follow, identity, path_of_bytes};
use saw_utils::encodings::surrogate_escape::{decoded, encoded};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::git_paths::composed_path;

use super::snapshot::Checkout;

const REGULAR_MODES: [&str; 2] = ["100644", "100755"];

/// List the changed paths that are the same file on disk as another name the index holds, with exactly
/// the text git stores for that name: the disk shows that name there, and nobody edited it.
pub fn shown_for_another_name(checkout: &Checkout<'_>, changed: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let Some(entries) = index_entries(checkout.git, checkout.repo) else { return Vec::new() };
    let mut alike: BTreeMap<String, Vec<&SurrogateText>> = BTreeMap::new();
    for name in entries.keys() {
        if let Some(text) = name.as_str() {
            alike.entry(composed_path(text, true)).or_default().push(name);
        }
    }
    changed.iter().filter(|path| holds_another_names_text(checkout, &entries, &alike, path)).cloned().collect()
}

/// Tell whether a changed path's file is that of another tracked name and holds that name's stored text.
fn holds_another_names_text(checkout: &Checkout<'_>, entries: &Entries, alike: &BTreeMap<String, Vec<&SurrogateText>>, path: &[u8]) -> bool {
    let name = decoded(path);
    let (Some(text), Some(relative)) = (name.as_str(), path_of_bytes(path)) else { return false };
    let place = checkout.repo.join(relative);
    let (Ok(here), Ok(bytes)) = (identity(&place, Follow::NoLinks), fs::read(&place)) else { return false };
    let others = alike.get(&composed_path(text, true)).into_iter().flatten().filter(|other| ***other != name);
    others.into_iter().any(|other| {
        let Some(other_place) = encoded(other).and_then(|bytes| path_of_bytes(&bytes)).map(|other| checkout.repo.join(other)) else { return false };
        let stored = match entries.get(*other).map(Vec::as_slice) {
            Some([(mode, object)]) if REGULAR_MODES.contains(&mode.as_str()) => blob(checkout.git, checkout.repo, object),
            _ => None,
        };
        identity(&other_place, Follow::NoLinks).is_ok_and(|there| there == here) && stored.is_some_and(|stored| stored == bytes)
    })
}
