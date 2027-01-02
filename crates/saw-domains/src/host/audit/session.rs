//! Opens what one audit reads with: saw's places for the run, a git handle that runs no
//! repository's hooks, the run's resolved policy, and every matcher over its signatures when
//! `--verify` asks the engine.

use std::cell::RefCell;
use std::io;
use std::rc::Rc;

use saw_detect::dependencies::advisories::SharedAdvisories;
use saw_detect::dependencies::advisories::iso_time::Now;
use saw_detect::signatures::{Signature, Signatures};
use saw_engine::examiner::local::GitAccess;
use saw_engine::examiner::matchers::MatcherSet;
use saw_engine::examiner::registry::{every_matcher, MatcherInputs};
use saw_engine::policy::Policy;
use saw_git::{Folders, Git};
use saw_platform::env::Environment;
use saw_platform::sandbox::Sandbox;

use super::content_judges::GlobalTree;
use crate::host::verify_folder::{FolderVerifier, DEFAULT_MAX_FILES};

/// What one audit reads with, and the warnings the advisory database gave while it was read.
pub struct AuditSession {
    sandbox: Sandbox,
    git: Git,
    policy: Policy,
    matchers: Option<MatcherSet>,
    global_tree: GlobalTree,
    warnings: Rc<RefCell<Vec<String>>>,
}

impl AuditSession {
    /// Open a session over the policy every check judges under, every matcher built when the audit
    /// content-checks what it finds, or say why it could not open.
    pub fn open(environment: Environment, now: Now, policy: Policy, content_check: bool) -> io::Result<AuditSession> {
        let sandbox = Sandbox::new(environment);
        let scratch = sandbox.scratch();
        let neutral = scratch.new_dir("git neutral", None)?.join("dir");
        std::fs::create_dir_all(&neutral)?;
        let folders = Folders { empty_hooks: scratch.new_dir("git hooks", None)?, neutral };
        let git = Git::new(folders, sandbox.env().os_variables().clone());
        let warnings: Rc<RefCell<Vec<String>>> = Rc::default();
        let kept = Rc::clone(&warnings);
        let warn: Rc<dyn Fn(&str)> = Rc::new(move |warning| kept.borrow_mut().push(warning.to_string()));
        let advisories = SharedAdvisories::in_folder(sandbox.stores().advisories(), now);
        let matchers = content_check.then(|| {
            let every: Vec<Signature> = policy.signatures().every_signature().into_iter().cloned().collect();
            every_matcher(&MatcherInputs { every_signature: &every, environment: sandbox.env(), advisories: &advisories, warn: Rc::clone(&warn) })
        });
        let global_tree = GlobalTree { advisories, warn };
        Ok(AuditSession { sandbox, git, policy, matchers, global_tree, warnings })
    }

    /// Return the environment the run reads.
    pub fn env(&self) -> &Environment {
        self.sandbox.env()
    }

    /// Return the git handle the run asks.
    pub fn git(&self) -> &Git {
        &self.git
    }

    /// Return the signatures of the run's policy, the operator's included.
    pub fn signatures(&self) -> &Signatures {
        self.policy.signatures()
    }

    /// Return what the global install tree's package audit reads.
    pub fn global_tree(&self) -> &GlobalTree {
        &self.global_tree
    }

    /// Return the folder content check, none when the run did not ask for one.
    pub fn verifier(&self) -> Option<FolderVerifier<'_>> {
        let matchers = self.matchers.as_ref()?;
        Some(FolderVerifier {
            policy: &self.policy,
            matchers,
            git: GitAccess { git: &self.git, pass: None, scratch: self.sandbox.scratch(), copies: None },
            home: self.sandbox.env().home(),
            max_files: DEFAULT_MAX_FILES,
        })
    }

    /// Return the warnings the advisory database gave, in order, each once.
    pub fn take_warnings(&self) -> Vec<String> {
        std::mem::take(&mut self.warnings.borrow_mut())
    }

    /// Remove what the run made in its scratch area, giving a reason for each part left behind.
    pub fn release(&self) -> Vec<String> {
        self.sandbox.scratch().release()
    }
}
