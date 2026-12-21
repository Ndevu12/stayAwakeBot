//! Finds the tree a commit with given parents should hold: its one parent, or git's clean merge of
//! its two, replayed in a repository saw owns and handed to the operator's.

use std::collections::BTreeSet;
use std::path::Path;

use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::Git;
use crate::history::GitRepo;
use crate::history::borrowed::Borrowed;
use crate::history::reads::{AutoMerge, Replay};
use crate::transfer::{Carry, adopt_objects};

/// Give the tree a commit with these parents should hold, None for a root or octopus commit or a
/// merge git could not replay, and the paths git could not combine on its own.
pub fn merge_baseline(git: &Git, scratch: &Scratch, repo: &Path, parents: &[String]) -> (Option<String>, BTreeSet<SurrogateText>) {
    match parents {
        [first, second] => match replayed_merge(git, scratch, repo, first, second) {
            Some(merged) => (Some(merged.tree), merged.conflicted.into_keys().collect()),
            None => (None, BTreeSet::new()),
        },
        [only] => (Some(only.clone()), BTreeSet::new()),
        _ => (None, BTreeSet::new()),
    }
}

/// Give git's 3-way merge of `first` and `second`, replayed over `repo`'s objects with the merged
/// tree handed to `repo`, None when there is no merge or its tree could not be handed over.
fn replayed_merge(git: &Git, scratch: &Scratch, repo: &Path, first: &str, second: &str) -> Option<AutoMerge> {
    let operator = GitRepo::new(repo, git, None);
    let borrowed = Borrowed::borrow(&operator, scratch, None, None).ok()?;
    let merged = borrowed.merge_tree(first, second)?;
    let known = [first.to_string(), second.to_string()];
    let carry = Carry { into: repo, from: borrowed.repository(), tips: std::slice::from_ref(&merged.tree), staged: &[], known: &known };
    adopt_objects(git, scratch, &carry).ok()?;
    Some(merged)
}
