//! Writes a commit's tree with planned entries put back or removed in a throwaway index, and reads
//! back where the plan did not land.

use std::path::Path;

use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_escape::encoded;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::calls::{READ_TREE_INTO_A_PRIVATE_INDEX, UPDATE_INDEX_ENTRIES, WRITE_TREE_OF_A_PRIVATE_INDEX};
use crate::governed::{fed, naming_the_index, output_of, succeeded};
use crate::history::GitRepo;
use crate::history::reads::{Entry, ObjectReads};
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
        let mut feed = Vec::new();
        for (path, entry) in plan {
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
