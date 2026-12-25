//! Scans stored versions with a policy's payload matchers alone, in batches that hold each path once.

use std::path::Path;

use saw_git::pushed::Introduced;

use super::batches::batches;
use super::pushed_versions::{BatchScan, PushedVersion};
use super::run::LocalRun;
use super::session::ScanSession;
use crate::policy::Policy;

/// One batch of versions with what its scan found, each finding's place naming one of them.
#[derive(Debug, Clone)]
pub struct VersionBatch {
    pub versions: Vec<Introduced>,
    pub scan: BatchScan,
}

impl ScanSession {
    /// Scan stored versions of a repository with the policy's payload matchers alone, in batches
    /// that hold each path once.
    pub fn payload_versions(&self, policy: &Policy, repo: &Path, versions: &[Introduced]) -> Vec<VersionBatch> {
        let payload = policy.payload_signatures();
        let run = LocalRun { signatures: &payload, ..self.local_run(policy, false) };
        let scanned = |versions: Vec<Introduced>| {
            let read: Vec<PushedVersion> = versions.iter().map(PushedVersion::of).collect();
            VersionBatch { scan: run.pushed_batch(repo, &read, &[]), versions }
        };
        batches(versions).into_iter().map(scanned).collect()
    }
}
