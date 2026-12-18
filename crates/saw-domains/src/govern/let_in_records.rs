//! Reads what `saw govern` let into a repository before: the commit it last let in, each file
//! content it let in under the current policy, and the held trees the user let in.

use std::collections::BTreeSet;
use std::path::Path;

use saw_engine::ledger::clean_trees::{CleanKey, TreesRecord, entry_for, recorded_clean_commit, scanned_clean};
use saw_engine::ledger::record_file::{field, read_object};
use saw_engine::policy::PolicyFingerprint;
use saw_engine::records::Records;
use saw_platform::sandbox::paths::real_path;
use saw_platform::sandbox::stores::Stores;
use saw_platform::sandbox::write::AtALink;
use saw_utils::data_value::Value;

/// One content let in: its path, mode and blob id.
pub type LetIn = (String, String, String);

/// Name the commit saw last let into a repository under the policy: applied by govern, or scanned
/// clean by a hook. None when there is none.
pub fn let_in_commit(records: &Records, stores: &Stores, root: &Path, policy: Option<&PolicyFingerprint>) -> Option<String> {
    let policy = policy?;
    let held = read_object(records, &stores.govern_applied(), AtALink::Refuse).ok().flatten()
        .and_then(|entries| field(&entries, &real_path(root).to_string_lossy()))
        .and_then(|key| key.as_text().map(String::from));
    if let Some((commit, rest)) = held.as_deref().and_then(|key| key.split_once(':'))
        && rest == policy.as_text()
        && !commit.is_empty()
    {
        return Some(commit.to_string());
    }
    recorded_clean_commit(records, stores, root, policy)
}

/// Read the contents govern let into a repository under the policy, none after a change of policy.
pub fn blobs_let_in(records: &Records, stores: &Stores, root: &Path, policy: Option<&PolicyFingerprint>) -> BTreeSet<LetIn> {
    let Some(policy) = policy else { return BTreeSet::new() };
    let kept = read_object(records, &stores.govern_let_in_blobs(), AtALink::Refuse).ok().flatten().and_then(|entries| field(&entries, &real_path(root).to_string_lossy()));
    let Some(kept) = kept.filter(|kept| kept.get("policy").as_ref().and_then(Value::as_text) == Some(policy.as_text())) else { return BTreeSet::new() };
    let Some(blobs) = kept.get("blobs") else { return BTreeSet::new() };
    let Some(listed) = blobs.as_list() else { return BTreeSet::new() };
    listed.iter().filter_map(|entry| {
        let parts = entry.as_list()?;
        let texts: Vec<String> = parts.iter().map(|part| part.as_text().map(String::from)).collect::<Option<_>>()?;
        (texts.len() == 3).then(|| (texts[0].clone(), texts[1].clone(), texts[2].clone()))
    }).collect()
}

/// Name the verdict of a held tree the user let into a repository, when it is this commit.
pub fn accepted_verdict(records: &Records, stores: &Stores, root: &Path, commit: &str) -> Option<String> {
    let entry = entry_for(records, stores, TreesRecord::GovernAccepted, root)?;
    let held = entry.get("commit");
    if held.as_ref().and_then(Value::as_text) != Some(commit) {
        return None;
    }
    entry.get("verdict").as_ref().and_then(Value::as_text).map(String::from)
}

/// Tell whether saw vouches for a tree: scanned clean by a hook, or let in by govern, clean or residue.
pub fn governed(records: &Records, stores: &Stores, root: &Path, key: &CleanKey) -> bool {
    scanned_clean(records, stores, root, key) || entry_for(records, stores, TreesRecord::GovernApplied, root).as_ref().and_then(Value::as_text) == Some(key.as_text())
}
