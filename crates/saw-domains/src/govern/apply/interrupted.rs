//! Says where the open folder is after an apply that did not finish: on the commit it was on, on
//! the update, or neither.

use std::collections::BTreeSet;
use std::path::Path;

use saw_git::repository_queries::RepositoryQueries;
use saw_git::working_tree::uncommitted::uncommitted_paths;
use saw_git::working_tree::{head_commit, paths_between};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_escape::encoded;

use super::Governing;

/// Say where the open folder is after an apply that did not finish: `base`, `update` or
/// `neither`. None when its status record names no apply under way.
pub fn interrupted_apply(governing: &Governing<'_>, repo: &Path) -> Option<String> {
    let record = governing.status.read(repo)?;
    let applying = record.get("applying").filter(|applying| applying.as_map().is_some())?;
    if record.get("phase").as_ref().and_then(Value::as_text) != Some("checking") {
        return None;
    }
    let field = |key: &str| applying.get(key).as_ref().and_then(Value::as_text).map(String::from);
    let (base, commit) = (field("base"), field("commit"));
    let git = governing.git;
    let queries = RepositoryQueries::new(git, None, repo);
    let head = head_commit(&queries).unwrap_or_default();
    let differing = base.as_deref().zip(commit.as_deref()).filter(|(base, commit)| !base.is_empty() && !commit.is_empty())
        .and_then(|(base, commit)| paths_between(&queries, base, commit));
    let changed = governing.new_place("a repository to compare files in").and_then(|place| uncommitted_paths(git, repo, &place));
    let (Some(differing), Some(changed)) = (differing, changed) else { return Some("neither".into()) };
    let recorded: BTreeSet<Vec<u8>> = applying.get("paths").and_then(|paths| paths.as_list().map(|listed| listed.iter().filter_map(|path| encoded(&path.to_surrogate_text()?)).collect())).unwrap_or_default();
    let touched = changed.iter().any(|path| differing.contains(path) || recorded.contains(path));
    let answer = match () {
        _ if !touched && Some(head.as_str()) == commit.as_deref() => "update",
        _ if !touched && Some(head.as_str()) == base.as_deref() => "base",
        _ => "neither",
    };
    Some(answer.into())
}
