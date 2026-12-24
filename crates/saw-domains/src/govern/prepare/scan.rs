//! Scans the files an update brings, as they will be written, and sets aside the findings the
//! folder already had on disk or in the commit saw last let in.

use std::path::Path;

use saw_engine::policy::Policy;
use saw_engine::scan::copied_files::{joined, scan_copies};
use saw_engine::scan::ScanSession;
use saw_git::Git;
use saw_git::governed::written::{BlobCopies, copy_out, copy_out_files};
use saw_model::finding::Finding;
use saw_model::scan_report::{ScanReport, ScanResult};
use saw_platform::sandbox::scratch::Scratch;

use super::super::held::set_aside_already_there;
use super::answers::{CLEAN, FINDINGS, INCOMPLETE};

/// What a scan of an update needs: the session it scans in, the policy, the git and scratch the
/// copies are made with, and the words each finding is described in.
pub struct Scanning<'a> {
    pub session: &'a ScanSession,
    pub policy: &'a Policy,
    pub git: &'a Git,
    pub scratch: &'a Scratch,
    pub describe: &'a dyn Fn(&Finding) -> String,
}

/// What the scan found, its exit, and the findings the folder already had.
pub struct Arrived {
    pub report: ScanReport,
    pub code: u8,
    pub already_there: Vec<Finding>,
}

/// The scan stopped at its deadline.
pub struct OutOfTime;

impl Scanning<'_> {
    /// Scan the files an update brought as they land, and set aside each finding the folder had
    /// before it at `folder` on disk or in `base`, the commit saw last let in.
    pub fn arrived(&self, root: &Path, landing: &BlobCopies, paths: &[Vec<u8>], base: &str, folder: Option<&Path>, generated_at: String) -> Result<Arrived, OutOfTime> {
        self.arrived_with(root, &[(landing, paths)], base, folder, generated_at)
    }

    /// Scan the files an update brought as they land and each other version of files it brings,
    /// given as (copies, paths), setting aside what the folder had before each.
    pub fn arrived_with(&self, root: &Path, sides: &[(&BlobCopies, &[Vec<u8>])], base: &str, folder: Option<&Path>, generated_at: String) -> Result<Arrived, OutOfTime> {
        let mut already = Vec::new();
        let mut result: Option<ScanResult> = None;
        for (copies, paths) in sides {
            let mut found = self.copies(copies)?;
            if !found.findings.is_empty() && (!base.is_empty() || folder.is_some()) {
                let before = self.before(root, base, folder, paths)?;
                already.extend(set_aside_already_there(&mut found, &before));
            }
            result = Some(match result {
                None => found,
                Some(earlier) => joined(earlier, found),
            });
        }
        let found = result.ok_or(OutOfTime)?;
        let report = ScanReport { generated_at, results: vec![found] };
        let code = if report.any_infected() { FINDINGS } else if report.any_error() { INCOMPLETE } else { CLEAN };
        let mut already_there: Vec<Finding> = Vec::new();
        for mut finding in already {
            finding.description = (self.describe)(&finding);
            finding.pre_existing = Some(true);
            if !already_there.contains(&finding) {
                already_there.push(finding);
            }
        }
        Ok(Arrived { report, code, already_there })
    }

    /// Scan the files an update changes in the form the folder had them before it.
    fn before(&self, root: &Path, base: &str, folder: Option<&Path>, names: &[Vec<u8>]) -> Result<ScanResult, OutOfTime> {
        let mut befores = Vec::new();
        if let Some(folder) = folder {
            befores.push(copy_out_files(self.scratch, folder, names, "the files an update changes, as they are on disk"));
        }
        if !base.is_empty() {
            befores.push(copy_out(self.git, self.scratch, root, base, names, "the files an update changed, as saw let them in"));
        }
        let mut result: Option<ScanResult> = None;
        for copies in &befores {
            let found = self.copies(copies)?;
            result = Some(match result {
                None => found,
                Some(earlier) => joined(earlier, found),
            });
        }
        result.ok_or(OutOfTime)
    }

    fn copies(&self, copies: &BlobCopies) -> Result<ScanResult, OutOfTime> {
        scan_copies(self.session, self.policy, copies).ok_or(OutOfTime)
    }
}
