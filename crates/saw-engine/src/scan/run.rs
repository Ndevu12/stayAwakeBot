//! Runs a scan of local targets as main's scan command runs one: each planned target scanned in a
//! git pass of its own, in the order planned, a target whose scan fails outright given an error.

use std::path::{Path, PathBuf};

use saw_detect::signatures::Signatures;
use saw_git::history::shared_copies::SharedCopies;
use saw_git::{Git, Pass};
use saw_model::scan_report::ScanResult;
use saw_platform::deadline::Deadline;
use saw_platform::files::path_text;
use saw_platform::sandbox::paths::real_path;
use saw_platform::sandbox::scratch::Scratch;
use saw_platform::worker_pool::{Moment, Work, run_inline_told};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::{SurrogateText, joined};
use saw_utils::patterns::PatternError;

use super::LocalScan;
use super::progress::TargetWork;
use super::saws_own::SawsOwn;
use crate::judge::Judgement;
use crate::examiner::local::GitAccess;
use crate::examiner::matchers::MatcherSet;
use crate::planner::{LocalPlan, LocalPlanner, PlannedTarget, bare_run_targets};
use crate::policy::ScanOptions;

/// The text a target's error gives when its scan stopped with no text of its own.
const STOPPED_WITH_NO_TEXT: &str = "the scan stopped";

/// The error of a target the run's deadline reached before its scan finished.
pub const DEADLINE_REASON: &str = crate::judge::OUT_OF_TIME;

/// The error of a run the deadline reached before it found its targets.
const DEADLINE_BEFORE_TARGETS: &str = "the scan reached its deadline before it found its targets";

/// What a run the deadline reached before it found its targets is named by when it was asked no path.
const NO_PATH_ASKED: &str = "the scan";

/// What every target of one local run is scanned with.
pub struct LocalRun<'a> {
    pub git: &'a Git,
    pub scratch: &'a Scratch,
    pub home: PathBuf,
    pub options: &'a ScanOptions,
    pub signatures: &'a Signatures,
    pub matchers: &'a MatcherSet,
    pub allowlist: &'a [Value],
    /// Say when each finding went in.
    pub date_findings: bool,
    /// The deadline the run stops at.
    pub deadline: Deadline,
    /// What judges a repository that holds the installed config, None under a policy no repository can hold.
    pub own: Option<&'a SawsOwn>,
}

/// One target's scan in a run's report: its result, why its scan stopped if it did, and the warnings
/// given while it was scanned.
#[derive(Debug, Clone)]
pub struct TargetScan {
    pub result: ScanResult,
    pub stopped: Option<String>,
    pub warnings: Vec<String>,
}

impl TargetScan {
    /// Build the scan of a target whose scan failed outright, from its name and the text its failure
    /// carried, None for none.
    pub fn failed(target: SurrogateText, why: Option<String>) -> TargetScan {
        let why = why.unwrap_or_else(|| STOPPED_WITH_NO_TEXT.to_string());
        TargetScan { result: unscanned(target, format!("scan worker failed: {why}")), stopped: Some(why), warnings: Vec::new() }
    }

    /// Build the scan of a target the run's deadline reached before its scan finished, from its name.
    pub fn past_deadline(target: SurrogateText) -> TargetScan {
        TargetScan { result: unscanned(target, DEADLINE_REASON.to_string()), stopped: Some(DEADLINE_REASON.to_string()), warnings: Vec::new() }
    }
}

/// Build the result of a run the deadline reached before it found its targets, named by the paths
/// it was asked.
pub fn deadline_before_targets(asked: &[SurrogateText]) -> ScanResult {
    let named = if asked.is_empty() { NO_PATH_ASKED.into() } else { joined(asked.iter().map(SurrogateText::view), ", ") };
    unscanned(named, DEADLINE_BEFORE_TARGETS.to_string())
}

/// Build the result of a target that was not scanned, from its name and its error.
pub fn unscanned(target: SurrogateText, error: String) -> ScanResult {
    ScanResult {
        target,
        source: "local".to_string(),
        findings: Vec::new(),
        error: Some(error),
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

impl LocalRun<'_> {
    /// Plan the targets a request names. Takes its paths and patterns. Returns the plan, or the
    /// pattern that cannot be read.
    pub fn plan(&self, patterns: &[SurrogateText]) -> Result<LocalPlan, PatternError> {
        let pass = Pass::default();
        self.planner(&pass).resolve_local_targets(patterns)
    }

    /// Plan the targets of paths named on the line, each folder with the files in it that no
    /// repository below it holds.
    pub fn plan_named(&self, patterns: &[SurrogateText]) -> Result<LocalPlan, PatternError> {
        let pass = Pass::default();
        self.planner(&pass).judging_what_no_repository_holds().resolve_local_targets(patterns)
    }

    /// Plan one folder by its path, rooted at that folder whatever repository holds it.
    pub fn planned_folder(&self, folder: &Path) -> PlannedTarget {
        let pass = Pass::default();
        self.planner(&pass).folder_itself(folder)
    }

    /// Name what a run that names no target covers: the config's own targets, with each repository under the home
    /// folder that holds the config, else the home folder.
    pub fn bare_run_targets(&self, configured: &[String]) -> Vec<SurrogateText> {
        let mut covered = bare_run_targets(configured, &self.home);
        if !configured.is_empty() {
            let home = real_path(&self.home);
            covered.extend(self.folders_holding_the_config().iter().filter(|folder| folder.starts_with(&home)).map(|folder| path_text(folder)));
        }
        covered
    }

    fn folders_holding_the_config(&self) -> Vec<PathBuf> {
        self.own.map(|own| own.folders_holding(self.git)).unwrap_or_default()
    }

    fn planner<'p>(&'p self, pass: &'p Pass) -> LocalPlanner<'p> {
        LocalPlanner::new(self.git, Some(pass), self.home.clone(), self.options).until(self.deadline).always_finding(self.folders_holding_the_config())
    }

    /// Name a target the way a report shows it: its label, the home folder written `~`. Takes the
    /// target. Returns the name.
    pub fn shown_name(&self, planned: &PlannedTarget) -> SurrogateText {
        shown_name(&self.home, planned)
    }

    /// Scan each target on this thread, in order, telling when each begins and when it finishes in
    /// time.
    pub fn scan_each(&self, targets: &[PlannedTarget], told: impl FnMut(Moment<'_, TargetScan>)) -> Vec<TargetScan> {
        run_inline_told(targets, self, self.deadline, told)
    }

    /// Measure the work a target holds in a git pass of its own.
    pub fn work_of(&self, planned: &PlannedTarget) -> TargetWork {
        self.judging(planned).scanning(|scan| scan.work_of(planned, &self.shown_name(planned)))
    }

    /// Judge one target in a git pass of its own under the name its report shows.
    pub fn judged(&self, planned: &PlannedTarget, display: &SurrogateText) -> Judgement {
        self.judging(planned).scanning(|scan| scan.scan(planned, display))
    }

    /// Scan one target in a git pass of its own, giving its result.
    pub(super) fn scan_target(&self, planned: &PlannedTarget) -> ScanResult {
        self.scan_target_as(planned, &self.shown_name(planned))
    }

    /// Scan one target in a git pass of its own under the name its report shows, giving its result.
    pub(super) fn scan_target_as(&self, planned: &PlannedTarget, display: &SurrogateText) -> ScanResult {
        self.judging(planned).scanning(|scan| ScanResult::from(&scan.scan(planned, display)))
    }

    /// Run some work with a target's scan in a git pass of its own, giving what the work gives.
    pub(super) fn scanning<T>(&self, work: impl FnOnce(&LocalScan<'_>) -> T) -> T {
        let pass = Pass::default();
        let copies = SharedCopies::new(self.scratch);
        let planner = LocalPlanner::new(self.git, Some(&pass), self.home.clone(), self.options);
        let scan = LocalScan {
            planner: &planner,
            options: self.options,
            signatures: self.signatures,
            matchers: self.matchers,
            allowlist: self.allowlist,
            home: self.home.clone(),
            git: Some(GitAccess { git: self.git, pass: Some(&pass), scratch: self.scratch, copies: Some(&copies) }),
            date_findings: self.date_findings,
            deadline: self.deadline,
        };
        work(&scan)
    }
}

impl Work<PlannedTarget> for LocalRun<'_> {
    type State = ();
    type Value = TargetScan;

    fn state(&self) {}

    fn run(&self, _: &mut (), planned: &PlannedTarget) -> TargetScan {
        TargetScan { result: self.scan_target(planned), stopped: None, warnings: Vec::new() }
    }

    fn stopped(&self, planned: &PlannedTarget, why: Option<String>) -> TargetScan {
        TargetScan::failed(self.shown_name(planned), why)
    }

    fn past_deadline(&self, planned: &PlannedTarget) -> TargetScan {
        TargetScan::past_deadline(self.shown_name(planned))
    }
}

/// Name a target the way a report shows it, under a home folder: its label, the home folder
/// written `~`.
pub(super) fn shown_name(home: &Path, planned: &PlannedTarget) -> SurrogateText {
    path_text(&planned.label()).view().replace_text(path_text(home).view(), "~")
}
