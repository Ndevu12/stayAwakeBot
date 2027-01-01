//! Recovers into a mirror every commit the push log names: fetches the ones it lacks, then pins each
//! one no branch or pull-request ref reaches under `refs/recovered/`.

use std::collections::BTreeSet;
use std::path::Path;

use saw_git::mirror_recovery::{commits_held, pin_recovered, reached_by_branches_and_pull_refs};
use saw_utils::data_value::Value;

use super::RepositoryCopier;

/// The id git writes for no commit.
const NO_COMMIT: &str = "0000000000000000000000000000000000000000";
/// The fields of an activity event that name a commit.
const COMMIT_FIELDS: [&str; 2] = ["before", "after"];

/// The commits recovery pinned and the ones GitHub no longer serves, each sorted.
pub(super) struct Recovered {
    pub pinned: Vec<String>,
    pub unretrievable: Vec<String>,
}

/// Gives every whole commit id the events name as before or after, sorted and once each.
pub(super) fn logged_commits(events: &[Value]) -> Vec<String> {
    let named = |event: &Value| COMMIT_FIELDS.iter().filter_map(|field| event.get(field)?.as_text().map(String::from)).collect::<Vec<_>>();
    let ids: BTreeSet<String> = events.iter().flat_map(named).filter(|id| is_commit_id(id) && id != NO_COMMIT).collect();
    ids.into_iter().collect()
}

/// Fetches the logged commits the mirror lacks, then pins each held one no branch or pull-request ref reaches.
pub(super) fn recover(copier: &dyn RepositoryCopier, slug: &str, mirror: &Path, logged: &[String]) -> Result<Recovered, String> {
    let runner = copier.runner();
    let held = commits_held(runner, mirror, logged).map_err(|error| error.to_string())?;
    let missing: Vec<String> = logged.iter().filter(|id| !held.contains(*id)).cloned().collect();
    if !missing.is_empty() {
        copier.fetch_commits(slug, mirror, &missing);
    }
    let fetched = commits_held(runner, mirror, &missing).map_err(|error| error.to_string())?;
    let unretrievable: Vec<String> = missing.into_iter().filter(|id| !fetched.contains(id)).collect();
    let reached = reached_by_branches_and_pull_refs(runner, mirror).map_err(|error| error.to_string())?;
    let pinned: Vec<String> = logged.iter().filter(|id| !unretrievable.contains(id) && !reached.contains(*id)).cloned().collect();
    pin_recovered(runner, mirror, &pinned).map_err(|error| error.to_string())?;
    Ok(Recovered { pinned, unretrievable })
}

/// Tells whether text is a whole commit id in lowercase hex.
fn is_commit_id(text: &str) -> bool {
    text.len() == 40 && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}
