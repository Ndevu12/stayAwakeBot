//! Writes a commit's tree with planned entries put back or removed in a throwaway index, and reads
//! back where the plan did not land.

use std::collections::BTreeSet;
use std::path::Path;

use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_escape::encoded;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::calls::{LS_FILES_STAGE, READ_TREE_INTO_A_PRIVATE_INDEX, UPDATE_INDEX_ENTRIES, WRITE_TREE_OF_A_PRIVATE_INDEX};
use crate::governed::{fed, naming_the_index, output_of, succeeded};
use crate::history::GitRepo;
use crate::history::reads::{Entry, ObjectReads};
use crate::working_tree::listings::{Listing, entries};
use crate::{Git, Request};

/// Write `commit`'s tree with each planned entry set, or its path removed where the plan has none,
/// giving the tree, None when git could not write it.
pub fn write_corrected(git: &Git, scratch: &Scratch, repo: &Path, commit: &str, plan: &[(SurrogateText, Option<Entry>)], zero: &str) -> Option<String> {
    let place = scratch.new_dir("a throwaway index", None).ok()?;
    let env = naming_the_index(git, &place.join("index"));
    let written = (|| {
        let mut reading = Request::new(Some(repo), READ_TREE_INTO_A_PRIVATE_INDEX.with(&[commit]));
        reading.env = Some(&env);
        if !succeeded(git, &reading) {
            return None;
        }
        let mut listing = Request::new(Some(repo), LS_FILES_STAGE.call());
        listing.env = Some(&env);
        let mut indexed: BTreeSet<Vec<u8>> = entries(&output_of(git, &listing)?, Listing::Index)?.into_keys().collect();
        let mut feed = Vec::new();
        for (path, entry) in plan {
            if !placed(&mut indexed, encoded(path)?, entry.is_some()) {
                return None;
            }
            let (mode, id) = entry.as_ref().map_or(("0", zero), |entry| (entry.mode.as_str(), entry.oid.as_str()));
            feed.extend([mode.as_bytes(), b" ", id.as_bytes(), b"\t", &encoded(path)?, b"\0"].concat());
        }
        let mut setting = fed(repo, UPDATE_INDEX_ENTRIES.call(), feed);
        setting.env = Some(&env);
        if !succeeded(git, &setting) {
            return None;
        }
        let mut writing = Request::new(Some(repo), WRITE_TREE_OF_A_PRIVATE_INDEX.call());
        writing.env = Some(&env);
        let tree = String::from_utf8_lossy(&output_of(git, &writing)?).trim().to_string();
        (!tree.is_empty()).then_some(tree)
    })();
    scratch.release_path(&place);
    written
}

/// List the planned paths the written tree does not hold the planned entry at.
pub fn not_applied(objects: &GitRepo<'_>, tree: &str, plan: &[(SurrogateText, Option<Entry>)]) -> Vec<SurrogateText> {
    plan.iter().filter(|(path, entry)| objects.entry_at(tree, path).is_none_or(|written| written != *entry)).map(|(path, _)| path.clone()).collect()
}

/// Set or remove one path in the listed index paths the way `update-index --add --cacheinfo` and
/// `--force-remove` do, telling whether git sets it: no where a file and a folder would share a name.
fn placed(indexed: &mut BTreeSet<Vec<u8>>, path: Vec<u8>, added: bool) -> bool {
    if !added {
        indexed.remove(&path);
        return true;
    }
    let below: Vec<u8> = [path.as_slice(), b"/"].concat();
    let holds_a_folder = indexed.range(below.clone()..).next().is_some_and(|listed| listed.starts_with(&below));
    let under_a_file = path.iter().enumerate().any(|(at, byte)| *byte == b'/' && indexed.contains(&path[..at]));
    if holds_a_folder || under_a_file {
        return false;
    }
    indexed.insert(path);
    true
}
