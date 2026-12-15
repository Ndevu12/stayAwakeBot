//! Opens what one scan of local targets reads with: saw's places for the run, a git handle that
//! runs no repository's hooks, and every matcher, the advisory database loaded once for all.

use std::cell::RefCell;
use std::io;
use std::path::PathBuf;
use std::rc::Rc;

use saw_detect::dependencies::advisories::iso_time::Now;
use saw_detect::signatures::Signature;
use saw_git::{Folders, Git};
use saw_platform::deadline::Deadline;
use saw_platform::env::Environment;
use saw_platform::sandbox::Sandbox;
use saw_platform::sandbox::scratch::Scratch;
use saw_platform::worker_pool::run_ordered;
use saw_platform::workers::resolve_jobs;

use super::LocalRun;
use super::concurrent::ConcurrentRun;
use super::run::TargetScan;
use crate::examiner::matchers::MatcherSet;
use crate::examiner::registry::{MatcherInputs, every_matcher};
use crate::planner::PlannedTarget;
use crate::policy::Policy;

/// What one scan run reads with, and the warnings the advisory database gave while it was read.
pub struct ScanSession {
    sandbox: Sandbox,
    git: Git,
    now: Now,
    matchers: MatcherSet,
    warnings: Rc<RefCell<Vec<String>>>,
    deadline: Deadline,
}

impl ScanSession {
    /// Open a session from the environment, the policy, the moment the advisory database's age is
    /// counted to and the deadline the run stops at, or say why its folders could not be made.
    pub fn open(environment: Environment, policy: &Policy, now: Now, deadline: Deadline) -> io::Result<ScanSession> {
        let sandbox = Sandbox::new(environment);
        let scratch = sandbox.scratch();
        let neutral = scratch.new_dir("git neutral", None)?.join("dir");
        std::fs::create_dir_all(&neutral)?;
        let folders = Folders { empty_hooks: scratch.new_dir("git hooks", None)?, neutral };
        let git = Git::new(folders, sandbox.env().os_variables().clone()).until(deadline);
        let warnings: Rc<RefCell<Vec<String>>> = Rc::default();
        let matchers = matchers_for(sandbox.env(), sandbox.stores().advisories(), policy, now, &warnings);
        Ok(ScanSession { sandbox, git, now, matchers, warnings, deadline })
    }

    /// Return the home folder `~` names.
    pub fn home(&self) -> PathBuf {
        self.sandbox.env().home()
    }

    /// Start a run of local targets under a policy. Takes the policy and whether each finding says
    /// when it went in. Returns the run.
    pub fn local_run<'s>(&'s self, policy: &'s Policy, date_findings: bool) -> LocalRun<'s> {
        LocalRun {
            git: &self.git,
            scratch: self.sandbox.scratch(),
            home: self.home(),
            options: policy.options(),
            signatures: policy.signatures(),
            matchers: &self.matchers,
            allowlist: policy.allowlist(),
            date_findings,
            deadline: self.deadline,
        }
    }

    /// Tell whether the run's deadline has passed, never for a run with no deadline.
    pub fn deadline_passed(&self) -> bool {
        self.deadline.passed()
    }

    /// Scan the targets of a local run on the workers the policy's count gives for them, calling
    /// `finished` as each finishes in time, and give each target's scan in the targets' order.
    pub fn scan_targets(&self, policy: &Policy, date_findings: bool, targets: &[PlannedTarget], mut finished: impl FnMut(&TargetScan)) -> Vec<TargetScan> {
        let asked = policy.jobs().map(|count| i64::try_from(count).unwrap_or(i64::MAX));
        let workers = resolve_jobs(asked, targets.len());
        if workers <= 1 {
            return self.local_run(policy, date_findings).scan_each(targets, finished);
        }
        let concurrent = ConcurrentRun {
            git: &self.git,
            scratch: self.sandbox.scratch(),
            environment: self.sandbox.env(),
            advisories: self.sandbox.stores().advisories(),
            now: self.now,
            home: self.home(),
            bytes: policy.bytes(),
            date_findings,
            deadline: self.deadline,
        };
        run_ordered(targets, workers, &concurrent, self.deadline, |_, scan| finished(scan))
    }

    /// Return the run's scratch area, where it keeps what it gives the operator.
    pub fn scratch(&self) -> &Scratch {
        self.sandbox.scratch()
    }

    /// Remove what the run made in its scratch area. Returns a reason for each part left behind.
    pub fn release(&self) -> Vec<String> {
        self.sandbox.scratch().release()
    }

    /// Return the warnings the advisory database gave, in order.
    pub fn warnings(&self) -> Vec<String> {
        self.warnings.borrow().clone()
    }
}

/// Build every matcher under a policy, each warning the advisory database gives pushed onto a list.
pub(super) fn matchers_for(environment: &Environment, advisories: PathBuf, policy: &Policy, now: Now, warnings: &Rc<RefCell<Vec<String>>>) -> MatcherSet {
    let every: Vec<Signature> = policy.signatures().every_signature().into_iter().cloned().collect();
    let kept = Rc::clone(warnings);
    every_matcher(&MatcherInputs {
        every_signature: &every,
        environment,
        advisories,
        now,
        warn: Rc::new(move |warning| kept.borrow_mut().push(warning.to_string())),
    })
}
