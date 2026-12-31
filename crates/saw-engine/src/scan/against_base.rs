//! Tells which findings of a repository its base already has, and which the change brings: a finding is in the base only
//! where git and a scan of the base's own files show it there.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use saw_git::Git;
use saw_git::history::GitRepo;
use saw_git::history::deliveries::{commit_at, commit_named, is_ancestor};
use saw_git::history::reads::{ObjectReads, SYMLINK_MODE};
use saw_git::inside_a_repository::is_bare_repository;
use saw_git::repository_queries::{RepositoryQueries, is_shallow};
use saw_git::waiting::is_git_directory;
use saw_model::documents::scan::ComparedBase;
use saw_model::finding::Finding;
use saw_model::scan_report::ScanResult;
use saw_platform::deadline::finished_before_deadline;
use saw_platform::files::{path_of_bytes, path_of_text, path_text};
use saw_platform::sandbox::paths::real_path;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::git_paths::composed_path;

use super::ScanSession;
use super::commit_copy::{CommitCopy, Held, HeldNow};
use crate::examiner::folder::exact_name;
use crate::planner::PlannedTarget;
use crate::policy::Policy;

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

/// Where a finding stands beside the base.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    InTheBase,
    Brought,
    /// Its commit is in neither the base's history nor the history checked out.
    OutsideCheckedOutHistory,
}

/// What the base holds beside a target's findings, and the files of HEAD for a repository with none on disk.
struct Base<'a> {
    repo: GitRepo<'a>,
    commit: String,
    /// The commit checked out, None when git gives none.
    head: Option<String>,
    whole_history: bool,
    files: CommitCopy<'a>,
    bare: Option<CommitCopy<'a>>,
    found: ScanResult,
    /// Whether a name holds the same in the base as now, for each name asked about.
    unchanged: RefCell<HashMap<SurrogateText, bool>>,
}

/// Mark each finding of a target as already in the base or brought by the change, and note how many of each there are.
pub fn compare_with_base(session: &ScanSession, policy: &Policy, name: &BaseName, planned: &PlannedTarget, result: &mut ScanResult) {
    let judged = base_of(session, policy, name, planned, result).and_then(|base| {
        let answers: Option<Vec<Standing>> = every_finding(result).map(|finding| (!session.deadline_passed()).then(|| base.standing(&planned.root, finding))).collect();
        Ok((base, answers.ok_or_else(|| out_of_time(name))?))
    });
    let (base, answers) = judged.map_or_else(|why| (Err(why), Vec::new()), |(base, answers)| (Ok(base), answers));
    let (mut brought, mut there, mut outside) = (0_usize, 0_usize, 0_usize);
    for (finding, standing) in every_finding(result).zip(answers.into_iter().chain(std::iter::repeat(Standing::Brought))) {
        finding.pre_existing = Some(standing == Standing::InTheBase);
        finding.outside_checked_out_history = standing == Standing::OutsideCheckedOutHistory;
        match standing {
            Standing::InTheBase => there += 1,
            Standing::Brought => brought += 1,
            Standing::OutsideCheckedOutHistory => outside += 1,
        }
    }
    let reference = name.0.clone();
    let note = match &base {
        Ok(base) => {
            let short = &base.commit[..SHORT_ID];
            let elsewhere = if outside > 0 { format!(", {outside} in history this checkout does not hold") } else { String::new() };
            format!("Compared with {reference} ({short}): {brought} finding(s) brought by this change, {there} already there{elsewhere}.")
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
    let (git, root, reference) = (session.git(), planned.root.as_path(), &name.0);
    if !planned.paths_are_project_relative() {
        return Err(format!("This is not a git repository, so there is no {reference} to compare with."));
    }
    if session.deadline_passed() {
        return Err(out_of_time(name));
    }
    if let Some(around) = repository_that_brought(git, root) {
        return Err(format!("This repository came with the one in {}, so its own {reference} is not the base. Scan that one to compare it.", around.display()));
    }
    let repo = GitRepo::new(root, git, None);
    let commit = commit_at(&repo, reference).ok_or_else(|| format!("This repository does not hold {reference}. Fetch it, then scan again."))?;
    let whole_history = !is_shallow(&RepositoryQueries::new(git, None, root));
    let copied = |commit: &str| CommitCopy::written(git, session.scratch(), root, commit).ok_or_else(|| format!("The files of {reference} could not be read."));
    let bare = if is_git_directory(root) { is_bare_repository(git, None, root) } else { Some(false) };
    let bare = match bare {
        Some(false) => None,
        Some(true) => Some(copied(&commit_named(&repo, "HEAD"))?),
        None => return Err("Git gives no answer about this repository.".to_string()),
    };
    let files = copied(&commit)?;
    let mut names: Vec<PathBuf> = every_finding(result).filter(|finding| names_a_commit(finding).is_none()).flat_map(|finding| files_read(finding)).filter_map(|name| path_of_text(&name)).collect();
    names.sort();
    names.dedup();
    let run = session.local_run(policy, false);
    let judged = finished_before_deadline(|| run.judged(&files.planned(names), &path_text(root))).ok_or_else(|| out_of_time(name))?;
    let head = Some(commit_named(&repo, "HEAD")).filter(|commit| !commit.is_empty());
    Ok(Base { repo, commit, head, whole_history, files, bare, found: ScanResult::from(&judged), unchanged: RefCell::default() })
}

fn out_of_time(name: &BaseName) -> String {
    format!("The time ran out before the comparison with {}.", name.0)
}

/// Name a repository around this one whose last commit stores what stands here, None when nobody but the operator put it here.
fn repository_that_brought(git: &Git, root: &Path) -> Option<PathBuf> {
    let root = real_path(root);
    let folded = |name: &SurrogateText| composed_path(&name.as_replaced_str(), true);
    let stores = |around: &Path| {
        let repo = GitRepo::new(around, git, None);
        if repo.holds_a_commit() == Some(false) {
            return false;
        }
        let Some(here) = root.strip_prefix(around).ok().map(|name| folded(&exact_name(name))) else { return true };
        repo.entries_at("HEAD", None).is_none_or(|stored| stored.iter().any(|(name, _)| folded(name).strip_prefix(&here).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))))
    };
    root.ancestors().skip(1).filter(|around| around.join(".git").exists()).find(|around| stores(around)).map(Path::to_path_buf)
}

impl Base<'_> {
    /// Tell where a finding stands: in the base, outside the history checked out, or brought by the change.
    fn standing(&self, root: &Path, finding: &Finding) -> Standing {
        let Some(commit) = names_a_commit(finding) else {
            return if self.has(root, finding) { Standing::InTheBase } else { Standing::Brought };
        };
        let brought_back = written_by_its_commit(finding).any(|name| self.brought_back(root, commit, &name));
        if !self.whole_history || brought_back {
            return Standing::Brought;
        }
        if is_ancestor(&self.repo, commit, &self.commit) == Some(true) {
            return Standing::InTheBase;
        }
        let checked_out = self.head.as_deref().map(|head| is_ancestor(&self.repo, commit, head));
        if checked_out == Some(Some(false)) { Standing::OutsideCheckedOutHistory } else { Standing::Brought }
    }

    /// Tell whether the base has a finding in a file: the same finding in the base's own files.
    fn has(&self, root: &Path, finding: &Finding) -> bool {
        let same = |there: &Finding| there.signature_id == finding.signature_id && there.path == finding.path && there.evidence == finding.evidence && there.confidence == finding.confidence;
        let accepted = self.found.accepted.iter().map(|accepted| &accepted.finding);
        let mut found = self.found.findings.iter().chain(&self.found.advisories).chain(&self.found.informational).chain(&self.found.weaknesses).chain(accepted).filter(|there| same(there));
        let unchanged = |finding: &Finding| files_read(finding).all(|name| self.has_the_same(root, &name));
        found.any(|there| finding.package.is_some() || unchanged(finding) && unchanged(there))
    }

    /// Tell whether the change made a file the base does not have, or gave one back what it holds in a commit.
    fn brought_back(&self, root: &Path, commit: &str, name: &SurrogateText) -> bool {
        let Some(now) = self.holds_now(root, name) else { return false };
        self.files.holds(name).is_none() || (!self.has_the_same(root, name) && self.holds_what(commit, name, &now.held))
    }

    /// Tell whether a commit holds this at a name, yes when git does not give what it holds there.
    fn holds_what(&self, commit: &str, name: &SurrogateText, now: &Held) -> bool {
        let Some(entries) = self.repo.entries_at(commit, Some(std::slice::from_ref(name))) else { return true };
        let Some((_, entry)) = entries.first() else { return false };
        self.repo.blob_bytes(&entry.oid).is_none_or(|there| match now {
            Held::File(here) => same_text(here, &there),
            Held::Link(target, _) => entry.mode == SYMLINK_MODE && path_of_bytes(&there).is_some_and(|there| *target == path_text(&there)),
        })
    }

    /// Tell whether a name holds the same in the base as now, a link and the file it leads to together, and opened there when it opens now. A file's text is compared with each `\r\n` read as `\n`.
    fn has_the_same(&self, root: &Path, name: &SurrogateText) -> bool {
        if let Some(known) = self.unchanged.borrow().get(name) {
            return *known;
        }
        let held = self.holds_now(root, name).zip(self.files.holds(name)).filter(|(now, before)| before.opens || !now.opens);
        let same = match held.map(|(now, before)| (now.held, before.held)) {
            Some((Held::File(here), Held::File(there))) => same_text(&here, &there),
            Some((Held::Link(here, file_here), Held::Link(there, file_there))) => {
                here == there && file_here.is_some() == file_there.is_some() && file_here.iter().zip(&file_there).all(|(here, there)| same_text(here, there))
            }
            None | Some(_) => false,
        };
        self.unchanged.borrow_mut().insert(name.clone(), same);
        same
    }

    fn holds_now(&self, root: &Path, name: &SurrogateText) -> Option<HeldNow> {
        match &self.bare {
            Some(files) => files.holds(name),
            None => HeldNow::at(&root.join(path_of_text(name)?)),
        }
    }
}

/// Give each finding of a target, its advisories, its informational findings, its weaknesses and those the allowlist accepts.
fn every_finding(result: &mut ScanResult) -> impl Iterator<Item = &mut Finding> {
    result.findings.iter_mut().chain(&mut result.advisories).chain(&mut result.informational).chain(&mut result.weaknesses).chain(result.accepted.iter_mut().map(|accepted| &mut accepted.finding))
}

fn names_a_commit(finding: &Finding) -> Option<&str> {
    finding.commit_sha.as_deref().filter(|commit| !commit.is_empty())
}

/// Name the files that carry the payload of a finding in a commit, every file it comes from when it names none.
fn written_by_its_commit(finding: &Finding) -> impl Iterator<Item = SurrogateText> + use<> {
    let carries: Vec<SurrogateText> = if finding.payload_paths.is_empty() { files_read(finding).collect() } else { finding.payload_paths.clone() };
    carries.into_iter()
}

/// Name every file a finding comes from.
fn files_read(finding: &Finding) -> impl Iterator<Item = SurrogateText> + use<> {
    let read: Vec<SurrogateText> = std::iter::once(&finding.path).chain(&finding.payload_paths).chain(&finding.also_reads).chain(&finding.related_paths).cloned().collect();
    read.into_iter()
}

fn same_text(here: &[u8], there: &[u8]) -> bool {
    here == there || without_carriage_returns(here) == without_carriage_returns(there)
}

/// Write each `\r\n` as `\n`, the way git stores a text file it checks out with `\r\n`.
fn without_carriage_returns(text: &[u8]) -> Vec<u8> {
    text.iter().enumerate().filter(|(at, byte)| **byte != b'\r' || text.get(at + 1) != Some(&b'\n')).map(|(_, byte)| *byte).collect()
}
