//! Judges the files of every branch of a repository, each branch as if it were checked out, reading each version of a file once.

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;

use saw_detect::matchers::{FilePath, Target};
use saw_detect::signatures::Signatures;
use saw_git::history::GitRepo;
use saw_git::history::deliveries::tree_named;
use saw_git::history_tips::every_branch;
use saw_git::own_view::OwnView;
use saw_model::documents::scan::JudgedBranches;
use saw_model::finding::Finding;
use saw_model::judgement::Source;
use saw_platform::deadline::finished_before_deadline;
use saw_platform::files::{path_of_text, path_text};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::commit_copy::CommitCopy;
use super::git_not_run::StallMark;
use super::{ASKS_GIT_ABOUT_THE_TREE, LocalScan, Reading, not_read_from_git};
use crate::examiner::checkout::CHECKED_OUT_ONLY;
use crate::examiner::local::{GitAccess, LocalTarget};
use crate::examiner::matcher_runs::run_matchers;
use crate::judge::{Evidence, Judgement, first_of, judge};
use crate::planner::PlannedTarget;

const NO_BRANCHES: &str = "This is not in a git repository, so it has no branches to judge.";
const UNLISTED: &str = "the branches of the repository";
const NOT_THE_HISTORY: &str = "Run `saw scan --history` to check earlier commits and tags too.";
/// What a line on settings git reads begins with. The ones the checkout tells of are the same for every branch.
const GIT_SETTINGS: &str = "git configuration ";
const BEHIND_A_FILTER: &str = "Files behind a git filter, such as the ones in Git LFS, were read as git stores them.";

/// A file of a branch and its version.
type Version = (SurrogateText, String);

/// A finding of some branches' files, and the branches that have it.
struct Sighting {
    finding: Finding,
    branches: Vec<String>,
}

/// The reading of one repository's branches, one after the other.
struct BranchReading<'s, 'a> {
    scan: &'s LocalScan<'a>,
    access: GitAccess<'a>,
    planned: &'s PlannedTarget,
    display: &'s SurrogateText,
    chosen: Signatures,
    copy: Option<CommitCopy<'a>>,
    judged: BTreeSet<Version>,
    flagged: HashMap<Version, Vec<Finding>>,
    sightings: Vec<Sighting>,
    found: Vec<Judgement>,
    unread: Vec<String>,
    notes: Vec<(String, Vec<String>)>,
    left_out: BTreeSet<String>,
}

impl<'a> LocalScan<'a> {
    /// Judge the files of every branch and fetched branch of a target's repository, and add what they give to its judgement. Gives the names of the folders left out.
    pub(super) fn judge_branches(&self, planned: &PlannedTarget, display: &SurrogateText, chosen: &Signatures, judged: &mut Judgement) -> BTreeSet<String> {
        let Some(access) = self.git.filter(|_| planned.paths_are_project_relative()) else {
            judged.add_notes([NO_BRANCHES.to_string()]);
            return BTreeSet::new();
        };
        let repo = GitRepo::new(planned.history_folder(), access.git, access.pass);
        let Some(listed) = every_branch(&OwnView::new(access.git, access.pass, planned.history_folder())) else {
            judged.add_unread([UNLISTED.to_string()]);
            return BTreeSet::new();
        };
        let mut trees: Vec<(String, String, Vec<String>)> = Vec::new();
        for (branch, tip) in listed.listed {
            let tree = tree_named(&repo, &tip);
            match trees.iter_mut().find(|(known, ..)| *known == tree) {
                Some((_, _, branches)) => branches.push(branch),
                None => trees.push((tree, tip, vec![branch])),
            }
        }
        let mut reading = BranchReading { scan: self, access, planned, display, chosen: chosen.clone(), copy: None, judged: BTreeSet::new(), flagged: HashMap::new(), sightings: Vec::new(), found: Vec::new(), unread: Vec::new(), notes: Vec::new(), left_out: BTreeSet::new() };
        let mut told = JudgedBranches { unread: listed.unread, ..JudgedBranches::default() };
        let mut in_time = true;
        for (tree, tip, branches) in trees {
            let read = in_time && !tree.is_empty() && {
                let read = finished_before_deadline(|| reading.read(&tip, &branches, judged));
                in_time = read.is_some();
                read == Some(true)
            };
            if read { &mut told.judged } else { &mut told.unread }.extend(branches);
        }
        let left_out = std::mem::take(&mut reading.left_out);
        reading.add_to(judged);
        judged.keep_branches(told);
        if judged.notes().iter().any(|note| note.as_replaced_str().starts_with(CHECKED_OUT_ONLY)) {
            judged.drop_notes_starting_with(CHECKED_OUT_ONLY);
            judged.add_notes([NOT_THE_HISTORY.to_string()]);
        }
        if !in_time {
            judged.ran_out_of_time();
        }
        left_out
    }
}

impl BranchReading<'_, '_> {
    /// Judge the files of one commit the branches named are at, false when any of them could not be read.
    fn read(&mut self, tip: &str, branches: &[String], checkout: &Judgement) -> bool {
        self.scan.deadline.stop_if_passed();
        let stalls = StallMark::of(self.access.pass);
        let copy = CommitCopy::written_over(self.copy.take(), self.access.git, self.access.scratch, self.planned.history_folder(), tip);
        let Some(copy) = copy else { return false };
        let Some(planned) = copy.in_place_of(self.planned) else {
            self.copy = Some(copy);
            return true;
        };
        self.chosen = self.scan.signatures.only(|name| name != ASKS_GIT_ABOUT_THE_TREE && self.scan.runs_on(name, &planned));
        let whole = self.scan.target_of(&planned, self.display, Reading::OnDisk);
        let files: Vec<(FilePath, Option<Version>)> = whole.files().into_iter().map(|file| (file.clone(), self.version_of(&copy, file))).collect();
        let is_new = |version: &Option<Version>| version.as_ref().is_none_or(|version| !self.judged.contains(version));
        let new: Vec<&FilePath> = files.iter().filter(|(_, version)| is_new(version)).map(|(file, _)| file).collect();
        let narrowed = PlannedTarget { include_only: Some(new.iter().filter_map(|file| path_of_text(file.exact())).collect::<Vec<PathBuf>>()), ..planned.clone() };
        let target = self.scan.target_of(&narrowed, self.display, Reading::OnDisk);
        let mut run = run_matchers(&target, self.scan.matchers, &self.chosen);
        let mut unread = target.folder().gaps().read_errors();
        unread.extend(not_read_from_git(target.held_in_git()));
        self.left_out.extend(target.folder().gaps().left_out());
        let behind_a_filter = copy.names_a_filter().then(|| BEHIND_A_FILTER.to_string());
        for note in target.folder().gaps().coverage_notes().into_iter().chain(behind_a_filter) {
            match self.notes.iter_mut().find(|(known, _)| *known == note) {
                Some((_, names)) => names.extend(branches.iter().cloned()),
                None => self.notes.push((note, branches.to_vec())),
            }
        }
        let (copied, repository) = (path_text(&planned.root).with_surrogates_replaced(), path_text(self.planned.history_folder()).with_surrogates_replaced());
        let mut here: Vec<Finding> = Vec::new();
        let mut of_files: HashMap<SurrogateText, Vec<Finding>> = HashMap::new();
        for name in &run.order {
            for mut finding in run.by_matcher.remove(name).into_iter().flatten() {
                if let Some(evidence) = finding.evidence.as_ref().map(SurrogateText::with_surrogates_replaced).filter(|evidence| evidence.contains(&copied)) {
                    finding.evidence = Some(evidence.replace(&copied, &repository).into());
                }
                if self.scan.matchers.get(name).is_some_and(|matcher| matcher.partitionable()) { of_files.entry(finding.path.clone()).or_default().push(finding) } else { here.push(finding) }
            }
        }
        let told_of_a_file = |why: &String| new.iter().any(|file| why.contains(file.shown()));
        let whole_run = !run.out_of_time && !run.one_stopped && unread.iter().all(told_of_a_file);
        for (file, version) in &files {
            let found = of_files.remove(file.exact());
            match version {
                Some(version) if self.judged.contains(version) => here.extend(self.flagged.get(version).into_iter().flatten().cloned()),
                Some(version) if whole_run && !unread.iter().any(|why| why.contains(file.shown())) => {
                    here.extend(found.iter().flatten().cloned());
                    self.judged.insert(version.clone());
                    self.flagged.extend(found.map(|found| (version.clone(), found)));
                }
                _ => here.extend(found.into_iter().flatten()),
            }
        }
        here.extend(of_files.into_values().flatten());
        let new = self.sighted(here, branches, checkout);
        self.judge(new, &whole);
        self.copy = Some(copy);
        let recorded: BTreeSet<String> = unread.iter().cloned().collect();
        unread.extend(stalls.outside_the_matchers(&recorded, &run.order));
        let whole_read = unread.is_empty();
        let told_already = |why: &String| why.starts_with(GIT_SETTINGS) && checkout.tells_of(why);
        let why = unread.into_iter().map(|why| why.replace(&copied, &repository)).filter(|why| !told_already(why));
        self.unread.extend(why.map(|why| format!("{}: {why}", first_of(branches))));
        if run.out_of_time {
            self.scan.deadline.stop_if_passed();
        }
        whole_read
    }

    /// Name the version of a file: its own, with those of the files a matcher reads beside it. None for one to read on every branch.
    fn version_of(&self, copy: &CommitCopy<'_>, file: FilePath) -> Option<Version> {
        let mut beside = self.chosen.groups().iter().filter_map(|(name, _)| self.scan.matchers.get(name)?.reads_beside(&file));
        let own = copy.version(file.exact())?.to_string();
        let whole = beside.try_fold(own, |version, other| Some(format!("{version} beside{}", copy.versions_in_any_case(other.exact())?)))?;
        Some((file.exact().clone(), whole))
    }

    /// Note which branches have each finding, giving the ones met for the first time that the checkout does not have.
    fn sighted(&mut self, here: Vec<Finding>, branches: &[String], checkout: &Judgement) -> Vec<Finding> {
        let mut new = Vec::new();
        let mut told: BTreeSet<usize> = BTreeSet::new();
        for finding in here {
            let known = self.sightings.iter().position(|sighting| is_same(&sighting.finding, &finding));
            let at = known.unwrap_or(self.sightings.len());
            if known.is_none() {
                self.sightings.push(Sighting { finding: finding.clone(), branches: Vec::new() });
                if !checkout.every_finding().any(|there| is_same(there, &finding)) {
                    new.push(finding);
                }
            }
            if told.insert(at) {
                self.sightings[at].branches.extend(branches.iter().cloned());
            }
        }
        new
    }

    /// Grade and date findings of the branch the copy holds now.
    fn judge(&mut self, findings: Vec<Finding>, target: &LocalTarget<'_>) {
        if findings.is_empty() {
            return;
        }
        let evidence = Evidence {
            target: self.display.clone(),
            source: Source::Local,
            by_matcher: HashMap::from([(String::new(), findings)]),
            matcher_order: vec![String::new()],
            read_errors: Vec::new(),
            coverage_notes: Vec::new(),
            merges_left_unchecked: Vec::new(),
            checkout: None,
            out_of_time: false,
            narrowed_to: Vec::new(),
            changes_since: None,
        };
        let mut judged = judge(evidence, self.scan.allowlist, &self.chosen.every_signature());
        if self.scan.date_findings {
            let _ = finished_before_deadline(|| target.date(&mut judged));
        }
        self.found.push(judged);
    }

    /// Add everything found to the checkout's judgement, each finding with the branches that have it.
    fn add_to(self, judged: &mut Judgement) {
        if let Some(copy) = self.copy {
            copy.release(self.access.scratch);
        }
        let sightings = self.sightings;
        judged.add_unread(self.unread);
        let told: BTreeSet<String> = judged.notes().iter().map(|note| note.as_replaced_str().into_owned()).collect();
        judged.add_notes(self.notes.into_iter().filter(|(note, _)| !told.contains(note)).map(|(note, branches)| format!("{note} On: {}.", first_of(&branches))));
        judged.add_branches(self.found, |finding| sightings.iter().find(|sighting| is_same(&sighting.finding, finding)).map_or_else(Vec::new, |sighting| sighting.branches.clone()));
    }
}

/// Tell whether two findings are one, met on two branches or before and after it was graded and dated.
fn is_same(one: &Finding, other: &Finding) -> bool {
    let told = |finding: &Finding| (finding.signature_id.clone(), finding.path.clone(), finding.line, finding.evidence.clone(), finding.related_paths.clone(), finding.payload_paths.clone());
    one.commit_sha == other.commit_sha && told(one) == told(other)
}
