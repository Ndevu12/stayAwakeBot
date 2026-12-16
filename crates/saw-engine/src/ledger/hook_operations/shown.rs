//! Keeps the infected findings a hook has shown for one git command.

use std::collections::BTreeSet;
use std::path::Path;

use saw_model::finding::{Confidence, Finding};
use saw_platform::sandbox::stores::Stores;
use saw_platform::sandbox::write::{AtALink, Mode};
use saw_utils::data_value::Value;
use saw_utils::json::value_writing::dumps;
use sha2::{Digest, Sha256};

use super::{entry_for, made_moments_ago, text};
use crate::ledger::clean_trees::roots::{names_a_folder, same_text, written_as};
use crate::ledger::record_file::{field, read_object};
use crate::records::Records;

const SAME_COMMAND_WITHIN_SECONDS: f64 = 120.0;
const MOST_FINDINGS_HELD_SHOWN: usize = 512;
const MOST_FINDINGS_NAMED: usize = 5;

/// Read the digests of the findings already shown for a git command in a repository moments ago,
/// none when the record cannot be read.
pub fn findings_shown(records: &Records, stores: &Stores, root: &Path, command: &str, now: f64) -> BTreeSet<String> {
    let Some(root) = written_as(root) else { return BTreeSet::new() };
    let Some(last) = read_object(records, &stores.hook_warnings_shown(), AtALink::FollowTrusted).ok().flatten().and_then(|record| entry_for(&record, &root)) else {
        return BTreeSet::new();
    };
    if !made_moments_ago(&last, command, now, SAME_COMMAND_WITHIN_SECONDS) {
        return BTreeSet::new();
    }
    let shown = last.as_map().and_then(|made| field(made, "shown"));
    shown.as_ref().and_then(Value::as_list).map(|digests| digests.iter().filter_map(|digest| digest.as_text().map(String::from)).collect()).unwrap_or_default()
}

/// Record the findings a warning named for a git command beside those already shown, keeping each
/// repository with a folder still there.
pub fn remember_shown(records: &Records, stores: &Stores, root: &Path, command: &str, already: &BTreeSet<String>, warned: &[Finding], now: f64) {
    let Some(root) = written_as(root) else { return };
    let path = stores.hook_warnings_shown();
    let mut held: Vec<(Value, Value)> = read_object(records, &path, AtALink::FollowTrusted)
        .ok()
        .flatten()
        .map(|record| record.iter().filter(|(named, _)| names_a_folder(named) && !same_text(named, &root)).collect())
        .unwrap_or_default();
    let mut named: Vec<&Finding> = warned.iter().collect();
    named.sort_by_key(|finding| finding.confidence != Confidence::Confirmed);
    let shown: BTreeSet<String> = already.iter().cloned().chain(named.iter().take(MOST_FINDINGS_NAMED).map(|finding| digest_of(finding))).collect();
    let listed = Value::list(shown.into_iter().take(MOST_FINDINGS_HELD_SHOWN).map(Value::Text).collect());
    let made = vec![(text("operation"), text(command)), (text("at"), Value::Float(now)), (text("shown"), listed)];
    held.push((Value::text(root), Value::map(made)));
    if let Some(written) = dumps(&Value::map(held)) {
        let _ = records.replace(&path, written.as_bytes(), Mode::AsAPlainWrite, AtALink::FollowTrusted);
    }
}

/// Name a finding by what it is and where: its signature, path, line and commit.
pub fn digest_of(finding: &Finding) -> String {
    let path: String = finding.path.code_points().into_iter().map(|point| char::from_u32(point).unwrap_or('?')).collect();
    let line = finding.line.filter(|line| *line != 0).map(|line| line.to_string()).unwrap_or_default();
    let joined = [finding.signature_id.as_str(), &path, &line, finding.commit_sha.as_deref().unwrap_or_default()].join("\0");
    Sha256::digest(joined.as_bytes()).iter().take(8).map(|byte| format!("{byte:02x}")).collect()
}
