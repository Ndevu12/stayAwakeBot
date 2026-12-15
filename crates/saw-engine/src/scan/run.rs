//! Runs a scan of local targets as main's scan command runs one: each planned target scanned in a
//! git pass of its own, in the order planned, a target whose scan fails outright given an error.

use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

use saw_detect::signatures::Signatures;
use saw_git::{Git, Pass};
use saw_model::scan_report::ScanResult;
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::data_value::Value;
use saw_utils::patterns::PatternError;

use super::LocalScan;
use crate::examiner::local::GitAccess;
use crate::examiner::matchers::MatcherSet;
use crate::planner::{LocalPlan, LocalPlanner, PlannedTarget};
use crate::policy::ScanOptions;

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
}

impl LocalRun<'_> {
    /// Plan the targets a request names. Takes its paths and patterns. Returns the plan, or the
    /// pattern that cannot be read.
    pub fn plan(&self, patterns: &[String]) -> Result<LocalPlan, PatternError> {
        let pass = Pass::default();
        LocalPlanner::new(self.git, Some(&pass), self.home.clone(), self.options).resolve_local_targets(patterns)
    }

    /// Name a target the way a report shows it: its label, the home folder written `~`. Takes the
    /// target. Returns the name.
    pub fn shown_name(&self, planned: &PlannedTarget) -> String {
        planned.label().to_string_lossy().replace(&*self.home.to_string_lossy(), "~")
    }

    /// Scan each target, in order. Takes the targets and what to do as each finishes. Returns each
    /// target's result.
    pub fn scan_each(&self, targets: &[PlannedTarget], mut finished: impl FnMut(&ScanResult)) -> Vec<ScanResult> {
        targets
            .iter()
            .map(|planned| {
                let result = self.scan_one(planned);
                finished(&result);
                result
            })
            .collect()
    }

    /// Scan one target in a git pass of its own. Takes the target. Returns its result, or an error
    /// result when its scan fails outright.
    fn scan_one(&self, planned: &PlannedTarget) -> ScanResult {
        let shown = self.shown_name(planned);
        let pass = Pass::default();
        let planner = LocalPlanner::new(self.git, Some(&pass), self.home.clone(), self.options);
        let scan = LocalScan {
            planner: &planner,
            options: self.options,
            signatures: self.signatures,
            matchers: self.matchers,
            allowlist: self.allowlist,
            home: self.home.clone(),
            git: Some(GitAccess { git: self.git, pass: Some(&pass), scratch: self.scratch }),
            date_findings: self.date_findings,
        };
        match catch_unwind(AssertUnwindSafe(|| scan.scan(planned, &shown))) {
            Ok(judged) => ScanResult::from(&judged),
            Err(failure) => failed(shown, &*failure),
        }
    }
}

/// Build the result of a target whose scan failed outright, as main's worker does. Takes the
/// target's name and the failure. Returns the result.
fn failed(target: String, failure: &(dyn Any + Send)) -> ScanResult {
    let why = failure
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| failure.downcast_ref::<&str>().copied())
        .unwrap_or("the scan stopped");
    ScanResult {
        target,
        source: "local".to_string(),
        findings: Vec::new(),
        error: Some(format!("scan worker failed: {why}")),
        advisories: Vec::new(),
        notes: Vec::new(),
        informational: Vec::new(),
        stored_payload: None,
        merges_left_unchecked: None,
    }
}
