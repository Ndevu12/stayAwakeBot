//! Scans the files an update brings, as they will be written, and sets aside the findings the
//! folder already had on disk or in the commit saw last let in.

use std::path::{Path, PathBuf};

use saw_engine::judge::unreadable;
use saw_engine::policy::Policy;
use saw_engine::scan::{ScanSession, notes_for};
use saw_git::Git;
use saw_git::governed::written::{BlobCopies, copy_out, copy_out_files, native};
use saw_model::documents::scan::AcceptedFinding;
use saw_model::finding::Finding;
use saw_model::scan_report::{ScanReport, ScanResult};
use saw_platform::deadline::finished_before_deadline;
use saw_platform::files::path_text;
use saw_platform::sandbox::scratch::Scratch;

use super::super::held::set_aside_already_there;
use super::answers::{CLEAN, FINDINGS, INCOMPLETE};
use super::lockfiles_after::{LockfilesAfter, Update};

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
    pub fn arrived(&self, update: &Update<'_>, landing: &BlobCopies, paths: &[Vec<u8>], base: &str, folder: Option<&Path>, generated_at: String) -> Result<Arrived, OutOfTime> {
        self.arrived_with(update, &[(landing, paths)], base, folder, generated_at)
    }

    /// Scan the files an update brought as they land and each other version of files it brings,
    /// given as (copies, paths), setting aside what the folder had before each.
    pub fn arrived_with(&self, update: &Update<'_>, sides: &[(&BlobCopies, &[Vec<u8>])], base: &str, folder: Option<&Path>, generated_at: String) -> Result<Arrived, OutOfTime> {
        let lockfiles = LockfilesAfter::of(self.git, update);
        let mut already = Vec::new();
        let mut result: Option<ScanResult> = None;
        for (copies, paths) in sides {
            let mut found = self.copies(copies, &lockfiles.held)?;
            if !found.findings.is_empty() && (!base.is_empty() || folder.is_some()) {
                let before = self.before(update.root, base, folder, paths)?;
                already.extend(set_aside_already_there(&mut found, &before));
            }
            result = Some(match result {
                None => found,
                Some(earlier) => joined(earlier, found),
            });
        }
        let mut found = result.ok_or(OutOfTime)?;
        self.note_manifests_of_removed(update, &lockfiles, &mut found);
        let report = ScanReport { generated_at, results: vec![found], unused_allowlist_rules: Vec::new() };
        let code = if report.any_infected() { FINDINGS } else if report.any_error() { INCOMPLETE } else { CLEAN };
        let mut already_there: Vec<Finding> = Vec::new();
        for mut finding in already {
            finding.description = (self.describe)(&finding);
            finding.pre_existing = Some(true);
            if !already_there.iter().any(|known| known.without_files_read() == finding.without_files_read()) {
                already_there.push(finding);
            }
        }
        Ok(Arrived { report, code, already_there })
    }

    /// Add the notes on the manifests an update leaves in place without their lockfile.
    fn note_manifests_of_removed(&self, update: &Update<'_>, lockfiles: &LockfilesAfter, found: &mut ScanResult) {
        if lockfiles.manifests_of_removed.is_empty() {
            return;
        }
        let manifests = copy_out(self.git, self.scratch, update.root, update.tree, &lockfiles.manifests_of_removed, "the manifests whose lockfile an update removes");
        let Ok(scanned) = self.copies(&manifests, &lockfiles.held) else { return };
        for note in scanned.notes {
            if !found.notes.contains(&note) {
                found.notes.push(note);
            }
        }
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
            let found = self.copies(copies, &[])?;
            result = Some(match result {
                None => found,
                Some(earlier) => joined(earlier, found),
            });
        }
        result.ok_or(OutOfTime)
    }

    /// Scan each folder of copies in a project that holds these lockfiles and join the results,
    /// errored when a file could not be copied.
    fn copies(&self, copies: &BlobCopies, lockfiles: &[PathBuf]) -> Result<ScanResult, OutOfTime> {
        let mut result: Option<ScanResult> = None;
        for (folder, names) in &copies.folders {
            let found = self.files(folder, names, lockfiles)?;
            result = Some(match result {
                None => found,
                Some(earlier) => joined(earlier, found),
            });
        }
        let mut result = match result {
            Some(result) => result,
            None => {
                let empty = self.scratch.new_dir("the files an update brought in", None).map_err(|_| OutOfTime)?;
                nothing_found(&empty)
            }
        };
        if !copies.not_copied.is_empty() {
            let names: Vec<String> = copies.not_copied.iter().map(|name| String::from_utf8_lossy(name).into_owned()).collect();
            result.keep_first_error(Some(&unreadable(&names)));
        }
        Ok(result)
    }

    /// Scan only the named files of a folder, in a project that holds these lockfiles.
    fn files(&self, folder: &Path, names: &[Vec<u8>], lockfiles: &[PathBuf]) -> Result<ScanResult, OutOfTime> {
        let run = self.session.local_run(self.policy, false);
        let mut target = run.planned_folder(folder);
        target.include_only = Some(names.iter().filter_map(|name| native(name)).collect());
        target.lockfiles_beside = lockfiles.to_vec();
        let judged = finished_before_deadline(|| run.judged(&target, &path_text(folder))).ok_or(OutOfTime)?;
        let mut result = ScanResult::from(&judged);
        let disclosed = notes_for(&target, &std::collections::BTreeSet::from([String::new()]));
        result.notes.retain(|note| !disclosed.iter().any(|told| note.as_str() == Some(told.as_str())));
        Ok(result)
    }
}

/// Join a second scan of the same update into the first: each finding, advisory, note and error of
/// both once, compared without the files each scan reached a finding through, and findings without when they went in.
pub fn joined(mut first: ScanResult, second: ScanResult) -> ScanResult {
    let undated = |finding: &Finding| Finding { went_in: None, ..finding.without_files_read() };
    for (kept, added) in [(&mut first.findings, second.findings), (&mut first.advisories, second.advisories), (&mut first.informational, second.informational), (&mut first.weaknesses, second.weaknesses)] {
        let seen: Vec<Finding> = kept.iter().map(undated).collect();
        kept.extend(added.into_iter().filter(|item| !seen.contains(&undated(item))));
    }
    for accepted in second.accepted {
        let without_files_read = |accepted: &AcceptedFinding| AcceptedFinding { finding: accepted.finding.without_files_read(), ..accepted.clone() };
        if !first.accepted.iter().any(|known| without_files_read(known) == without_files_read(&accepted)) {
            first.accepted.push(accepted);
        }
    }
    for note in second.notes {
        if !first.notes.contains(&note) {
            first.notes.push(note);
        }
    }
    for name in second.left_out {
        if !first.left_out.contains(&name) {
            first.left_out.push(name);
        }
    }
    first.keep_first_error(second.error.as_deref());
    if first.stored_payload.is_none() {
        first.stored_payload = second.stored_payload;
    }
    first
}

/// Give the result of scanning a folder of no files: nothing found.
fn nothing_found(folder: &Path) -> ScanResult {
    ScanResult {
        target: path_text(folder),
        source: "local".into(),
        findings: Vec::new(),
        error: None,
        advisories: Vec::new(),
        accepted: Vec::new(),
        notes: Vec::new(),
        informational: Vec::new(),
        weaknesses: Vec::new(),
        stored_payload: None,
        merges_left_unchecked: None,
        base: None,
        branches: None,
        left_out: Vec::new(),
    }
}
