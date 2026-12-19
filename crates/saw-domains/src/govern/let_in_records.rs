//! Reads what `saw govern` let into a repository before: the commit it last let in, each file
//! content it let in under the current policy, and the held trees the user let in.

use std::collections::BTreeSet;
use std::path::Path;

use saw_engine::ledger::clean_trees::{CleanKey, TreesRecord, entry_for, recorded_clean_commit, scanned_clean};
use saw_engine::ledger::record_file::read_object;
use saw_engine::policy::PolicyFingerprint;
use saw_engine::records::Records;
use saw_platform::os_text::os_text;
use saw_platform::sandbox::paths::real_path;
use saw_platform::sandbox::stores::Stores;
use saw_platform::sandbox::write::AtALink;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_escape::{decoded, encoded};

/// One content let in: its path in git's bytes, its mode and its blob id.
pub type LetIn = (Vec<u8>, String, String);

/// Name the commit saw last let into a repository under the policy: applied by govern, or scanned
/// clean by a hook. None when there is none.
pub fn let_in_commit(records: &Records, stores: &Stores, root: &Path, policy: Option<&PolicyFingerprint>) -> Option<String> {
    let policy = policy?;
    let held = kept_for(records, &stores.govern_applied(), root).and_then(|key| key.as_text().map(String::from));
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
    let kept = kept_for(records, &stores.govern_let_in_blobs(), root);
    let Some(kept) = kept.filter(|kept| kept.get("policy").as_ref().and_then(Value::as_text) == Some(policy.as_text())) else { return BTreeSet::new() };
    let Some(blobs) = kept.get("blobs") else { return BTreeSet::new() };
    let Some(listed) = blobs.as_list() else { return BTreeSet::new() };
    listed.iter().filter_map(|entry| {
        let parts = entry.as_list()?;
        let [path, mode, oid] = <[Value; 3]>::try_from(parts.iter().collect::<Vec<Value>>()).ok()?;
        Some((name_bytes(&path)?, mode.as_text()?.to_string(), oid.as_text()?.to_string()))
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

/// Read the entry a record keeps for a repository, keyed by its real path written byte for byte.
fn kept_for(records: &Records, record: &Path, root: &Path) -> Option<Value> {
    let entries = read_object(records, record, AtALink::Refuse).ok().flatten()?;
    Value::Map(entries).get_by(os_text(real_path(root).as_os_str()).view())
}

/// Turn a recorded name back into the bytes it was read from, None for text no name decodes to.
fn name_bytes(recorded: &Value) -> Option<Vec<u8>> {
    let text = recorded.to_surrogate_text()?;
    let bytes = encoded(&text)?;
    decoded(&bytes).view().points().eq(text.view().points()).then_some(bytes)
}
