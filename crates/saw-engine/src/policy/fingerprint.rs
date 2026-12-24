//! Names the policy a judgement was reached under, so that a record of the judgement holds only
//! under the same policy, the same build and the same advisory database.

use saw_utils::data_value::{Shared, Value};
use sha2::{Digest, Sha256};

use super::advisory_database::AdvisoryDatabase;
use super::build_identity::BuildIdentity;
use super::{COVERAGE_RULE, Policy, ScanOptions};
use saw_utils::encodings::hex::lower_hex;

/// The name of one policy under one build and one advisory database. Only
/// `Policy::fingerprint` makes one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PolicyFingerprint(String);

impl PolicyFingerprint {
    /// Return the fingerprint as lower-case hex text.
    pub fn as_text(&self) -> &str {
        &self.0
    }
}

impl Policy {
    /// Name the policy for the ledger. Takes the build that judges and the advisory database in use.
    /// Returns the fingerprint, or None when a judgement under the policy depends on what saw
    /// cannot name: an external audit, or a database manifest that cannot be read.
    pub fn fingerprint(&self, build: &BuildIdentity, database: &AdvisoryDatabase) -> Option<PolicyFingerprint> {
        let Policy { config: _, options, jobs: _, requires_advisory_db, signatures, allowlist, configured_local_targets: _, github_accounts: _, reports_dir: _, bytes: _ } = self;
        let ScanOptions {
            exclude_dirs,
            exclude_dirs_named,
            keep_dirs,
            max_file_bytes,
            remote_clone_depth,
            scan_build_outputs,
            deep,
            history,
            branches,
            dependency_advisories,
            external_audit,
        } = options;
        if *external_audit {
            return None;
        }
        let database = match database {
            AdvisoryDatabase::Absent => Value::list(vec![Value::plain_text("absent")]),
            AdvisoryDatabase::Manifest(digest) => Value::list(vec![Value::plain_text("manifest"), Value::plain_text(digest)]),
            AdvisoryDatabase::Unreadable => return None,
        };
        let folders = |names: &std::collections::BTreeSet<String>| Value::Set(Shared::filled(names.iter().map(|name| Value::plain_text(name)).collect()));
        let groups = signatures
            .groups()
            .iter()
            .map(|(matcher, group)| Value::list(vec![Value::plain_text(matcher), Value::list(group.iter().map(|signature| signature.fields().clone()).collect())]))
            .collect();
        let parts = [
            ("build", Value::list(vec![Value::plain_text(build.commit()), Value::plain_text(build.target())])),
            ("advisory database", database),
            ("exclude_dirs", folders(exclude_dirs)),
            ("coverage", Value::list(vec![Value::plain_text(COVERAGE_RULE), Value::Bool(*exclude_dirs_named)])),
            ("keep_dirs", folders(keep_dirs)),
            ("max_file_bytes", Value::Integer(*max_file_bytes)),
            ("remote_clone_depth", Value::Integer(*remote_clone_depth)),
            ("scan_build_outputs", Value::Bool(*scan_build_outputs)),
            ("deep", Value::Bool(*deep)),
            ("history", Value::Bool(*history)),
            ("branches", Value::Bool(*branches)),
            ("dependency_advisories", Value::Bool(*dependency_advisories)),
            ("require_db", Value::Bool(*requires_advisory_db)),
            ("signatures", Value::list(groups)),
            ("allowlist", Value::list(allowlist.clone())),
        ];
        let whole = Value::Map(Shared::filled(parts.into_iter().map(|(name, part)| (Value::plain_text(name), part)).collect()));
        let mut form = Vec::new();
        whole.write_exact_form(&mut form);
        Some(PolicyFingerprint(lower_hex(&Sha256::digest(&form))))
    }
}
