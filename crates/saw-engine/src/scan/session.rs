//! Opens what one scan of local targets reads with: saw's places for the run, a git handle that
//! runs no repository's hooks, and every matcher, the advisory database loaded once for all.

use std::cell::RefCell;
use std::io;
use std::path::PathBuf;
use std::rc::Rc;

use saw_detect::dependencies::advisories::iso_time::Now;
use saw_detect::signatures::Signature;
use saw_git::{Folders, Git};
use saw_platform::env::Environment;
use saw_platform::sandbox::Sandbox;
use saw_platform::sandbox::scratch::Scratch;

use super::LocalRun;
use crate::examiner::matchers::MatcherSet;
use crate::examiner::registry::{MatcherInputs, every_matcher};
use crate::policy::Policy;

/// What one scan run reads with, and the warnings the advisory database gave while it was read.
pub struct ScanSession {
    sandbox: Sandbox,
    git: Git,
    matchers: MatcherSet,
    warnings: Rc<RefCell<Vec<String>>>,
}

impl ScanSession {
    /// Open a session. Takes the environment, the policy and the moment the advisory database's
    /// age is counted to. Returns the session, or why its folders could not be made.
    pub fn open(environment: Environment, policy: &Policy, now: Now) -> io::Result<ScanSession> {
        let sandbox = Sandbox::new(environment);
        let scratch = sandbox.scratch();
        let neutral = scratch.new_dir("git neutral", None)?.join("dir");
        std::fs::create_dir_all(&neutral)?;
        let folders = Folders { empty_hooks: scratch.new_dir("git hooks", None)?, neutral };
        let git = Git::new(folders, sandbox.env().os_variables().clone());
        let every: Vec<Signature> = policy.signatures().every_signature().into_iter().cloned().collect();
        let warnings: Rc<RefCell<Vec<String>>> = Rc::default();
        let kept = Rc::clone(&warnings);
        let matchers = every_matcher(&MatcherInputs {
            every_signature: &every,
            environment: sandbox.env(),
            advisories: sandbox.stores().advisories(),
            now,
            warn: Rc::new(move |warning| kept.borrow_mut().push(warning.to_string())),
        });
        Ok(ScanSession { sandbox, git, matchers, warnings })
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
        }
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
