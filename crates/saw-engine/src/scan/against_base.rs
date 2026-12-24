//! Tells which findings of a repository its base already has, and which the change brings: a finding is in the base only
//! where git and a scan of the base's own files show it there.

use std::path::Path;

use saw_git::attributes::regular_file;
use saw_git::governed::written::{BlobCopies, copy_out, native};
use saw_git::history::GitRepo;
use saw_git::history::deliveries::{commit_at, commit_named, is_ancestor};
use saw_git::repository_queries::{RepositoryQueries, is_shallow};
use saw_git::waiting::is_git_directory;
use saw_model::documents::scan::ComparedBase;
use saw_model::finding::Finding;
use saw_model::scan_report::ScanResult;
use saw_utils::encodings::surrogate_escape::encoded;

use super::ScanSession;
use super::copied_files::scan_copies;
use crate::planner::PlannedTarget;
use crate::policy::Policy;

const LARGEST_FILE_COMPARED: u64 = 16 << 20;
const SHORT_ID: usize = 12;

/// The base a run compares each repository with: a whole ref name or a whole commit id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseName(String);

impl BaseName {
    /// Accept a name that stands for one commit only: `refs/...` or a whole commit id. None for a short name.
    pub fn whole(name: &str) -> Option<BaseName> {
        let is_id = matches!(name.len(), 40 | 64) && name.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        (is_id || name.strip_prefix("refs/").is_some_and(|rest| !rest.is_empty())).then(|| BaseName(name.to_string()))
    }
}

/// What the base holds beside a target's findings, and the files of HEAD for a repository with none on disk.
struct Base<'a> {
    repo: GitRepo<'a>,
    commit: String,
    whole_history: bool,
    copies: BlobCopies,
    bare: Option<BlobCopies>,
    found: ScanResult,
}

/// Mark each finding of a target as already in the base or brought by the change, and note how many of each there are.
pub fn compare_with_base(session: &ScanSession, policy: &Policy, name: &BaseName, planned: &PlannedTarget, result: &mut ScanResult) {
    let base = base_of(session, policy, name, planned, result);
    let mut counted = [0_usize; 2];
    for finding in every_finding(result) {
        let there = base.as_ref().is_ok_and(|base| base.has(&planned.root, finding));
        finding.pre_existing = Some(there);
        counted[usize::from(there)] += 1;
    }
    let reference = name.0.clone();
    let note = match &base {
        Ok(base) => {
            let [brought, there] = counted;
            let short = &base.commit[..SHORT_ID];
            format!("Compared with {reference} ({short}): {brought} finding(s) brought by this change, {there} already there.")
        }
        Err(why) => format!("{why} Every finding counts as brought by this change."),
    };
    result.notes.push(note.into());
    if base.as_ref().is_ok_and(|base| !base.whole_history) && every_finding(result).any(|finding| names_a_commit(finding).is_some()) {
        result.notes.push("This clone holds only part of the history, so each finding in a commit counts as brought by this change. `git fetch --unshallow` gets the rest.".into());
    }
    result.base = Some(ComparedBase { reference, commit: base.ok().map(|base| base.commit) });
}

/// Read what the base holds of the files a target's findings come from, or say why it could not be read.
fn base_of<'a>(session: &'a ScanSession, policy: &Policy, name: &BaseName, planned: &PlannedTarget, result: &mut ScanResult) -> Result<Base<'a>, String> {
    let reference = &name.0;
    if !planned.paths_are_project_relative() {
        return Err(format!("This is not a git repository, so there is no {reference} to compare with."));
    }
    let out_of_time = || format!("The time ran out before the comparison with {reference}.");
    if session.deadline_passed() {
        return Err(out_of_time());
    }
    let repo = GitRepo::new(&planned.root, session.git(), None);
    let commit = commit_at(&repo, reference).ok_or_else(|| format!("This repository does not hold {reference}. Fetch it, then scan again."))?;
    let whole_history = !is_shallow(&RepositoryQueries::new(session.git(), None, &planned.root));
    let mut names: Vec<Vec<u8>> = every_finding(result).filter(|finding| names_a_commit(finding).is_none()).filter_map(|finding| files_read(finding)).flatten().collect();
    names.sort();
    names.dedup();
    let copied_at = |commit: &str| copy_out(session.git(), session.scratch(), &planned.root, commit, &names, "the files with findings, from git");
    let copies = copied_at(&commit);
    let bare = is_git_directory(&planned.root).then(|| copied_at(&commit_named(&repo, "HEAD")));
    let found = scan_copies(session, policy, &copies).ok_or_else(out_of_time)?;
    Ok(Base { repo, commit, whole_history, copies, bare, found })
}

impl Base<'_> {
    /// Tell whether the base has a finding: its commit in the base's history, or the same finding in the base's own files.
    fn has(&self, root: &Path, finding: &Finding) -> bool {
        if let Some(commit) = names_a_commit(finding) {
            return self.whole_history && is_ancestor(&self.repo, commit, &self.commit) == Some(true);
        }
        let same = |there: &Finding| there.signature_id == finding.signature_id && there.path == finding.path && there.evidence == finding.evidence && there.confidence == finding.confidence;
        let found = self.found.findings.iter().chain(&self.found.advisories).chain(&self.found.informational).any(same);
        found && (finding.package.is_some() || self.has_the_same_files(root, finding))
    }

    /// Tell whether each file a finding comes from has the same text in the base.
    fn has_the_same_files(&self, root: &Path, finding: &Finding) -> bool {
        let Some(names) = files_read(finding) else { return false };
        names.iter().all(|name| {
            let here = match &self.bare {
                Some(files) => copied(files, name),
                None => native(name).and_then(|path| regular_file(&root.join(path), LARGEST_FILE_COMPARED)),
            };
            here.zip(copied(&self.copies, name)).is_some_and(|(here, there)| without_carriage_returns(&here) == without_carriage_returns(&there))
        })
    }
}

/// Give each finding of a target, its advisories and informational findings included.
fn every_finding(result: &mut ScanResult) -> impl Iterator<Item = &mut Finding> {
    result.findings.iter_mut().chain(&mut result.advisories).chain(&mut result.informational)
}

fn names_a_commit(finding: &Finding) -> Option<&str> {
    finding.commit_sha.as_deref().filter(|commit| !commit.is_empty())
}

/// Name every file a finding comes from in git's bytes, None when one has no such name.
fn files_read(finding: &Finding) -> Option<Vec<Vec<u8>>> {
    let related = finding.related_paths.iter().map(|path| Some(path.as_bytes().to_vec()));
    std::iter::once(&finding.path).chain(&finding.payload_paths).chain(&finding.also_reads).map(encoded).chain(related).collect()
}

/// Read the copy of a file, None when it was not copied.
fn copied(copies: &BlobCopies, name: &Vec<u8>) -> Option<Vec<u8>> {
    let (folder, _) = copies.folders.iter().find(|(_, held)| held.contains(name))?;
    regular_file(&folder.join(native(name)?), LARGEST_FILE_COMPARED)
}

/// Write each `\r\n` as `\n`, the way git stores a text file it checks out with `\r\n`.
fn without_carriage_returns(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for (at, byte) in text.iter().enumerate() {
        if *byte != b'\r' || text.get(at + 1) != Some(&b'\n') {
            out.push(*byte);
        }
    }
    out
}
