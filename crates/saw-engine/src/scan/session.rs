//! Opens what one scan of local targets reads with: saw's places for the run, a git handle that
//! runs no repository's hooks, and every matcher, the advisory database loaded once for all.

use std::cell::RefCell;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

use saw_detect::dependencies::advisories::SharedAdvisories;
use saw_detect::dependencies::advisories::iso_time::Now;
use saw_detect::matchers::dependency_audit::{InstalledAuditors, auditors};
use saw_detect::signatures::Signature;
use saw_git::remote::{GithubCloner, GithubToken};
use saw_git::{Folders, Git};
use saw_platform::deadline::{Deadline, reached};
use saw_platform::env::Environment;
use saw_platform::programs::auditors::AuditorPrograms;
use saw_platform::sandbox::Sandbox;
use saw_platform::sandbox::stores::Stores;
use saw_platform::sandbox::scratch::Scratch;
use saw_platform::worker_pool::{Moment, panic_text, run_ordered_told};
use saw_platform::workers::resolve_jobs;

use super::LocalRun;
use super::concurrent::ConcurrentRun;
use super::progress::ScanProgress;
use super::remote::RemoteRun;
use super::remote_cloning::RemoteCloning;
use super::run::TargetScan;
use super::saws_own::SawsOwn;
use crate::examiner::matchers::MatcherSet;
use crate::examiner::registry::{MatcherInputs, every_matcher_with_auditors};
use crate::planner::PlannedTarget;
use crate::policy::Policy;

/// What one scan run reads with, and the warnings the advisory database gave while it was read.
pub struct ScanSession {
    sandbox: Sandbox,
    git: Git,
    advisories: Arc<SharedAdvisories>,
    matchers: MatcherSet,
    own: Option<SawsOwn>,
    warnings: Rc<RefCell<Vec<String>>>,
    deadline: Deadline,
    auditors: Arc<dyn AuditorPrograms>,
}

impl ScanSession {
    /// Open a session from the environment, the policy, the moment the database's age is counted to,
    /// the deadline and what starts the external auditors, or say why its folders could not be made.
    pub fn open(environment: Environment, policy: &Policy, now: Now, deadline: Deadline, auditors: Arc<dyn AuditorPrograms>) -> io::Result<ScanSession> {
        let sandbox = Sandbox::new(environment);
        let scratch = sandbox.scratch();
        let neutral = scratch.new_dir("git neutral", None)?.join("dir");
        std::fs::create_dir_all(&neutral)?;
        let folders = Folders { empty_hooks: scratch.new_dir("git hooks", None)?, neutral };
        let git = Git::new(folders, sandbox.env().os_variables().clone()).until(deadline);
        let warnings: Rc<RefCell<Vec<String>>> = Rc::default();
        let advisories = SharedAdvisories::in_folder(sandbox.stores().advisories(), now);
        let matchers = matchers_for(sandbox.env(), &advisories, policy, &warnings, &auditors);
        let own = SawsOwn::beside(policy, sandbox.env(), &advisories, &warnings, &auditors);
        Ok(ScanSession { sandbox, git, advisories, matchers, own, warnings, deadline, auditors })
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
            own: self.own.as_ref(),
        }
    }

    /// Tell whether the run's deadline has passed, never for a run with no deadline.
    pub fn deadline_passed(&self) -> bool {
        self.deadline.passed()
    }

    /// Scan the targets of a local run on the workers the policy's count gives for them, telling the
    /// progress each moment on this thread, and give each target's scan in the targets' order.
    pub fn scan_targets(&self, policy: &Policy, date_findings: bool, targets: &[PlannedTarget], progress: &mut dyn ScanProgress) -> Vec<TargetScan> {
        let run = self.local_run(policy, date_findings);
        if let [sole] = targets {
            return sole_target_scan(&run, sole, progress);
        }
        progress.targets_started(targets.len());
        let told = |moment: Moment<'_, TargetScan>| match moment {
            Moment::Started(index) => progress.target_started(index, &run.shown_name(&targets[index])),
            Moment::Finished(index, scan) => progress.target_finished(index, scan),
        };
        let asked = policy.jobs().map(|count| i64::try_from(count).unwrap_or(i64::MAX));
        let workers = resolve_jobs(asked, targets.len());
        if workers <= 1 {
            return run.scan_each(targets, told);
        }
        run_ordered_told(targets, workers, &self.workers(policy, date_findings), self.deadline, told)
    }

    /// Clone and scan GitHub repositories on the workers the policy's count gives for them, with a token
    /// or none, telling the progress each moment on this thread, and give each scan in the slugs' order.
    pub fn scan_remote(&self, policy: &Policy, date_findings: bool, slugs: &[String], token: Option<String>, progress: &mut dyn ScanProgress) -> Vec<TargetScan> {
        let cloner = GithubCloner::new(&self.git, token.map(GithubToken::new));
        self.scan_remote_through(policy, date_findings, slugs, &cloner, progress)
    }

    /// Scan GitHub repositories as `scan_remote` does, cloned through the cloning given.
    pub fn scan_remote_through(&self, policy: &Policy, date_findings: bool, slugs: &[String], cloner: &dyn RemoteCloning, progress: &mut dyn ScanProgress) -> Vec<TargetScan> {
        progress.targets_started(slugs.len());
        let told = |moment: Moment<'_, TargetScan>| match moment {
            Moment::Started(index) => progress.target_started(index, &(&slugs[index]).into()),
            Moment::Finished(index, scan) => progress.target_finished(index, scan),
        };
        let depths = policy.bytes().clone_depths(slugs, policy.options().remote_clone_depth, &self.git);
        let run = RemoteRun { workers: self.workers(policy, date_findings), cloner, depths, clones_whole: policy.options().history };
        let asked = policy.jobs().map(|count| i64::try_from(count).unwrap_or(i64::MAX));
        run_ordered_told(slugs, resolve_jobs(asked, slugs.len()), &run, self.deadline, told)
    }

    /// Build what each worker of a run builds its policy and matchers from.
    fn workers<'s>(&'s self, policy: &'s Policy, date_findings: bool) -> ConcurrentRun<'s> {
        ConcurrentRun {
            git: &self.git,
            scratch: self.sandbox.scratch(),
            environment: self.sandbox.env(),
            advisories: &self.advisories,
            home: self.home(),
            bytes: policy.bytes(),
            date_findings,
            deadline: self.deadline,
            auditors: &self.auditors,
        }
    }

    /// Return the git handle the run asks with, which runs no repository's hooks.
    pub fn git(&self) -> &Git {
        &self.git
    }

    /// Return the places saw keeps its stores for this run.
    pub fn stores(&self) -> Stores<'_> {
        self.sandbox.stores()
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

/// Scan a sole target, telling the progress it began and the work it holds to a reporter that shows
/// it, its scan cut short when the deadline passes while the work is measured.
fn sole_target_scan(run: &LocalRun<'_>, sole: &PlannedTarget, progress: &mut dyn ScanProgress) -> Vec<TargetScan> {
    progress.sole_target_started(&sole.root);
    if progress.shows_work() {
        match catch_unwind(AssertUnwindSafe(|| run.work_of(sole))) {
            Ok(work) => progress.sole_target_work(&run.shown_name(sole), &work),
            Err(carried) if reached(&*carried) => return vec![TargetScan::past_deadline(run.shown_name(sole))],
            Err(carried) => return vec![TargetScan::failed(run.shown_name(sole), panic_text(&*carried))],
        }
    }
    run.scan_each(std::slice::from_ref(sole), |_| {})
}

/// Build every matcher under a policy, each warning the advisory database gives pushed onto a list
/// and the installed external auditors started by what the run was given.
pub(super) fn matchers_for(environment: &Environment, advisories: &Arc<SharedAdvisories>, policy: &Policy, warnings: &Rc<RefCell<Vec<String>>>, programs: &Arc<dyn AuditorPrograms>) -> MatcherSet {
    let every: Vec<Signature> = policy.signatures().every_signature().into_iter().cloned().collect();
    let kept = Rc::clone(warnings);
    let inputs = MatcherInputs {
        every_signature: &every,
        environment,
        advisories,
        warn: Rc::new(move |warning| kept.borrow_mut().push(warning.to_string())),
    };
    every_matcher_with_auditors(&inputs, Box::new(InstalledAuditors::new(Arc::clone(programs), auditors())))
}
