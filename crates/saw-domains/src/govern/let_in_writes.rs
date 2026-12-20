//! Records what `saw govern` let into a repository: the tree it checked clean, the tree it let in,
//! a held tree the user let in, and each file content it let in, skipping a failed write.

use std::path::Path;

use saw_engine::ledger::clean_trees::{TreesRecord, entry_for, remember_entry};
use saw_engine::records::Records;
use saw_platform::sandbox::stores::Stores;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;

const MOST_LET_IN_BLOBS: usize = 50000;

/// Record the strictly clean scan of the tree let into a repository in the hooks' scan cache.
pub fn remember_clean(records: &Records, stores: &Stores, root: &Path, mark: &str) {
    let _ = remember_entry(records, stores, TreesRecord::ScanCache, root, Value::Text(mark.into()));
}

/// Record a tree govern let into a repository, clean or residue.
pub fn remember_applied(records: &Records, stores: &Stores, root: &Path, mark: &str) {
    let _ = remember_entry(records, stores, TreesRecord::GovernApplied, root, Value::Text(mark.into()));
}

/// Record that the user let a held tree into a repository, with the verdict saw gave it.
pub fn remember_accepted(records: &Records, stores: &Stores, root: &Path, commit: &str, verdict: &str) {
    let held = Value::map(vec![(text("commit"), text(commit)), (text("verdict"), text(verdict))]);
    let _ = remember_entry(records, stores, TreesRecord::GovernAccepted, root, held);
}

/// Record the contents govern let into a repository, each as (path, mode, blob id), under the
/// digest of the policy they were judged by, keeping the latest 50000.
pub fn remember_blobs(records: &Records, stores: &Stores, root: &Path, contents: &[Value], policy: &str) {
    if contents.is_empty() || policy.is_empty() {
        return;
    }
    let kept = entry_for(records, stores, TreesRecord::GovernLetInBlobs, root).filter(|kept| kept.as_map().is_some());
    let same_policy = kept.as_ref().and_then(|kept| kept.get("policy")).as_ref().and_then(Value::as_text) == Some(policy);
    let mut entries: Vec<Content> = if same_policy {
        kept.as_ref().and_then(|kept| kept.get("blobs")).and_then(|blobs| blobs.as_list().map(|listed| listed.iter().filter_map(|entry| content(&entry)).collect())).unwrap_or_default()
    } else {
        Vec::new()
    };
    let known = entries.clone();
    let mut arrived: Vec<Content> = contents.iter().filter_map(content).collect();
    arrived.sort();
    entries.extend(arrived.into_iter().filter(|entry| !known.contains(entry)));
    let latest = entries.split_off(entries.len().saturating_sub(MOST_LET_IN_BLOBS));
    let blobs = Value::list(latest.into_iter().map(|entry| Value::list(entry.into_iter().map(Value::text).collect())).collect());
    let held = Value::map(vec![(text("policy"), text(policy)), (text("blobs"), blobs)]);
    let _ = remember_entry(records, stores, TreesRecord::GovernLetInBlobs, root, held);
}

/// One recorded content: its path, mode and blob id, each kept with its lone surrogates.
type Content = Vec<SurrogateText>;

/// Read a recorded content as its three texts, None for anything else.
fn content(entry: &Value) -> Option<Content> {
    let parts: Content = entry.as_list()?.iter().map(|part| part.to_surrogate_text().map(|held| SurrogateText::from_code_points(held.code_points()))).collect::<Option<_>>()?;
    (parts.len() == 3).then_some(parts)
}

fn text(value: &str) -> Value {
    Value::Text(value.into())
}
