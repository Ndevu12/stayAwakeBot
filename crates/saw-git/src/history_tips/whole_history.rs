//! What an amend checks of a repository's own refs before rewriting: that it holds its whole
//! history, that each branch names a commit it holds, and which local tags point at a commit.

use std::collections::BTreeMap;

use saw_utils::program_text::decoded_text;

use super::branches::listed_branch_refs;
use crate::calls::{CAT_FILE_OBJECT_TYPES, FOR_EACH_REF_TAGS_AT, REV_PARSE_IS_SHALLOW};
use crate::own_view::OwnView;
use crate::stored::holds_its_objects;

/// Tell whether a repository holds its whole history: not shallow and fetching no object on demand.
pub fn holds_its_history(view: &OwnView) -> bool {
    let shallow = view.run(REV_PARSE_IS_SHALLOW.call(), &BTreeMap::new());
    shallow.is_some_and(|done| done.succeeded() && decoded_text(&done.stdout).trim() == "false") && holds_its_objects(view)
}

/// List the branch refs that name no commit the repository holds, None when git could not list them.
pub fn unreadable_branch_refs(view: &OwnView) -> Option<Vec<String>> {
    let listed = listed_branch_refs(view)?;
    if listed.is_empty() {
        return Some(Vec::new());
    }
    let mut refs: Vec<(String, String)> = listed.into_iter().map(|(_, name, oid)| (name, oid)).collect();
    refs.sort();
    refs.dedup();
    let feed: String = refs.iter().map(|(_, oid)| format!("{oid}\n")).collect();
    let kinds = decoded_text(&view.fed(CAT_FILE_OBJECT_TYPES.call(), feed.into_bytes())?);
    let answers: Vec<&str> = kinds.lines().collect();
    if answers.len() != refs.len() {
        return None;
    }
    Some(refs.into_iter().zip(answers).filter(|(_, kind)| !kind.ends_with("commit")).map(|((name, _), _)| name).collect())
}

/// List the local tags that point at any of the commits, by short name, each once.
pub fn local_tags_at(view: &OwnView, commits: &[String]) -> Vec<String> {
    let mut tags: Vec<String> = commits
        .iter()
        .filter_map(|commit| view.run(FOR_EACH_REF_TAGS_AT.with(&[commit]), &BTreeMap::new()))
        .flat_map(|done| decoded_text(&done.stdout).split_whitespace().map(str::to_string).collect::<Vec<_>>())
        .collect();
    tags.sort();
    tags.dedup();
    tags
}
