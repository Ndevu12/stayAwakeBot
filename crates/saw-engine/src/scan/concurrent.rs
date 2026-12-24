//! Scans the targets of a local run on worker threads: each worker builds its own policy, matchers
//! and advisory database from the bytes the run read, and keeps each target's warnings with it.

use std::cell::RefCell;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

use saw_detect::dependencies::advisories::iso_time::Now;
use saw_git::Git;
use saw_platform::deadline::{Deadline, reached};
use saw_platform::env::Environment;
use saw_platform::programs::auditors::AuditorPrograms;
use saw_platform::sandbox::scratch::Scratch;
use saw_platform::worker_pool::{Work, panic_text};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::run::{LocalRun, TargetScan, shown_name};
use super::saws_own::SawsOwn;
use super::session::matchers_for;
use crate::examiner::matchers::MatcherSet;
use crate::planner::PlannedTarget;
use crate::policy::{Policy, PolicyBytes};

/// The text a target's error gives when its worker could not build the run's policy again.
const NO_POLICY: &str = "the worker could not build the run's policy again";

/// What every worker of one local run shares, by reference or by copy.
pub struct ConcurrentRun<'a> {
    pub git: &'a Git,
    pub scratch: &'a Scratch,
    pub environment: &'a Environment,
    pub advisories: PathBuf,
    pub now: Now,
    pub home: PathBuf,
    pub bytes: &'a PolicyBytes,
    /// Say when each finding went in.
    pub date_findings: bool,
    /// The deadline the run stops at.
    pub deadline: Deadline,
    /// Starts the external auditors each worker's dependency audit runs.
    pub auditors: &'a Arc<dyn AuditorPrograms>,
}

/// What one worker builds before its first target: its policy, its matchers and the warnings its
/// advisory database gives.
pub struct Worker {
    policy: Policy,
    matchers: MatcherSet,
    own: Option<SawsOwn>,
    warnings: Rc<RefCell<Vec<String>>>,
}

impl Work<PlannedTarget> for ConcurrentRun<'_> {
    type State = Option<Worker>;
    type Value = TargetScan;

    fn state(&self) -> Option<Worker> {
        let policy = self.bytes.policy()?;
        let warnings: Rc<RefCell<Vec<String>>> = Rc::default();
        let matchers = matchers_for(self.environment, self.advisories.clone(), &policy, self.now, &warnings, self.auditors);
        let own = SawsOwn::beside(&policy, self.environment, self.advisories.clone(), self.now, &warnings, self.auditors);
        Some(Worker { policy, matchers, own, warnings })
    }

    fn run(&self, worker: &mut Option<Worker>, planned: &PlannedTarget) -> TargetScan {
        self.scan_as(worker, planned, &shown_name(&self.home, planned))
    }

    fn stopped(&self, planned: &PlannedTarget, why: Option<String>) -> TargetScan {
        TargetScan::failed(shown_name(&self.home, planned), why)
    }

    fn past_deadline(&self, planned: &PlannedTarget) -> TargetScan {
        TargetScan::past_deadline(shown_name(&self.home, planned))
    }
}

impl ConcurrentRun<'_> {
    /// Scan one target with a worker's state under the name its report shows, keeping the warnings
    /// its advisory database gave with it.
    pub(super) fn scan_as(&self, worker: &mut Option<Worker>, planned: &PlannedTarget, display: &SurrogateText) -> TargetScan {
        let Some(worker) = worker else { return TargetScan::failed(display.clone(), Some(NO_POLICY.to_string())) };
        let scanned = catch_unwind(AssertUnwindSafe(|| self.local_run(worker).scan_target_as(planned, display)));
        let warnings = worker.warnings.borrow_mut().drain(..).collect();
        match scanned {
            Ok(result) => TargetScan { result, stopped: None, warnings },
            Err(carried) if reached(&*carried) => resume_unwind(carried),
            Err(carried) => TargetScan { warnings, ..TargetScan::failed(display.clone(), panic_text(&*carried)) },
        }
    }

    /// Build a worker's run over what it built.
    fn local_run<'w>(&'w self, worker: &'w Worker) -> LocalRun<'w> {
        LocalRun {
            git: self.git,
            scratch: self.scratch,
            home: self.home.clone(),
            options: worker.policy.options(),
            signatures: worker.policy.signatures(),
            matchers: &worker.matchers,
            allowlist: worker.policy.allowlist(),
            date_findings: self.date_findings,
            deadline: self.deadline,
            own: worker.own.as_ref(),
        }
    }
}
