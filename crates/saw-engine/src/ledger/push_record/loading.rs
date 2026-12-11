//! Reads a push record as main reads it, keeping only entries of the shapes it writes, and says why a
//! record that is there could not be read.

use std::path::PathBuf;

use saw_platform::records::Records;
use saw_platform::sandbox::write::AtALink;
use saw_utils::data_value::{Shared, Value};

use super::PushRecord;
use crate::ledger::record_file::{self, field, read_object};
use crate::policy::PolicyFingerprint;

/// A push record read, and why it was read as empty when it was there but could not be read. The
/// versions an earlier push left to read are lost with it: the caller says that part of the check
/// of an earlier push could not be kept and names `saw scan --history`, before a save writes a fresh
/// record over it.
pub type Loaded = record_file::Loaded<PushRecord>;

impl PushRecord {
    /// Read a repository's record under a policy. Takes the records, the record's path
    /// (`Stores::push_record`) and the policy, none when it has no name. Returns the record, with
    /// verified versions from another policy dropped and what was still to read kept, empty for a
    /// record not there, and empty with the problem for a record that could not be read.
    pub fn load(records: &Records, path: PathBuf, policy: Option<&PolicyFingerprint>) -> Loaded {
        let mut record = PushRecord::new(path, policy);
        let problem = match read_object(records, &record.path, AtALink::Refuse) {
            Ok(Some(body)) => {
                record.take(&body);
                None
            }
            Ok(None) => None,
            Err(problem) => Some(problem),
        };
        Loaded { record, problem }
    }

    fn take(&mut self, body: &Shared<(Value, Value)>) {
        let same_policy = match (&self.policy, field(body, "policy")) {
            (Some(policy), Some(Value::Text(written))) => written == policy.as_text(),
            _ => false,
        };
        if let (true, Some(Value::List(verified))) = (same_policy, field(body, "verified")) {
            self.verified = verified.iter().filter_map(|key| key.to_surrogate_text()).collect();
        }
        if let Some(Value::List(unlisted)) = field(body, "unlisted") {
            self.unlisted = unlisted.iter().filter(is_unlisted_commit).collect();
        }
        if let Some(Value::List(pending)) = field(body, "pending") {
            self.pending = pending.iter().filter(is_pending_version).collect();
        }
    }
}

fn is_text(value: Option<Value>) -> bool {
    matches!(value, Some(Value::Text(_) | Value::TextWithSurrogates(_)))
}

fn is_unlisted_commit(entry: &Value) -> bool {
    let Value::Map(entry) = entry else { return false };
    let parents_are_text = match field(entry, "parents") {
        Some(Value::List(parents)) => parents.iter().all(|parent| is_text(Some(parent))),
        _ => false,
    };
    is_text(field(entry, "commit")) && is_text(field(entry, "role")) && parents_are_text
}

fn is_pending_version(entry: &Value) -> bool {
    let Value::Map(entry) = entry else { return false };
    ["path", "oid", "commit"].iter().all(|name| is_text(field(entry, name)))
}
