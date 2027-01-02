//! Judges a repository that holds the config saw's hooks were installed with: under saw's own policy.

use std::cell::{OnceCell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

use saw_detect::dependencies::advisories::SharedAdvisories;
use saw_git::Git;
use saw_platform::env::Environment;
use saw_platform::programs::auditors::AuditorPrograms;

use super::run::LocalRun;
use super::session::matchers_for;
use crate::examiner::matchers::MatcherSet;
use crate::planner::PlannedTarget;
use crate::policy::{JudgedRepository, Policy, PolicyBytes, RecordedFiles};

/// saw's own policy and its matchers, built for the first repository that needs them.
pub struct SawsOwn {
    recorded: RecordedFiles,
    judged_with: PolicyBytes,
    built: OnceCell<Option<(Policy, MatcherSet)>>,
    matchers: Box<dyn Fn(&Policy) -> MatcherSet>,
}

impl SawsOwn {
    /// Build what a run needs for such a repository, None under a policy no repository can hold.
    pub(super) fn beside(policy: &Policy, environment: &Environment, advisories: &Arc<SharedAdvisories>, warnings: &Rc<RefCell<Vec<String>>>, programs: &Arc<dyn AuditorPrograms>) -> Option<SawsOwn> {
        let recorded = policy.bytes().recorded_files();
        (!recorded.is_empty()).then(|| {
            let (environment, advisories, warnings, programs) = (environment.clone(), Arc::clone(advisories), Rc::clone(warnings), Arc::clone(programs));
            let matchers = move |own: &Policy| matchers_for(&environment, &advisories, own, &warnings, &programs);
            SawsOwn { recorded, judged_with: policy.bytes().clone(), built: OnceCell::new(), matchers: Box::new(matchers) }
        })
    }

    /// List the folder of each repository that holds the config, and of its other worktrees.
    pub(super) fn folders_holding(&self, git: &Git) -> Vec<PathBuf> {
        self.recorded.folders_holding(git)
    }

    fn for_repository(&self, judged: JudgedRepository<'_>, git: &Git) -> Option<&(Policy, MatcherSet)> {
        self.recorded.held_by(judged, git)?;
        let built = self.built.get_or_init(|| {
            let own = self.judged_with.without_the_config().policy()?;
            let matchers = (self.matchers)(&own);
            Some((own, matchers))
        });
        Some(built.as_ref().expect("saw reads the signatures it ships"))
    }
}

impl<'a> LocalRun<'a> {
    /// Give the run that judges a target: this one, or one under saw's own policy.
    pub(super) fn judging(&self, planned: &PlannedTarget) -> LocalRun<'a> {
        self.judging_repository(planned.repository_judged())
    }

    /// Give the run that judges a repository: this one, or one under saw's own policy.
    pub fn judging_repository(&self, judged: JudgedRepository<'_>) -> LocalRun<'a> {
        let same = LocalRun { home: self.home.clone(), ..*self };
        match self.own.and_then(|own| own.for_repository(judged, self.git)) {
            None => same,
            Some((policy, matchers)) => LocalRun { options: policy.options(), signatures: policy.signatures(), allowlist: policy.allowlist(), matchers, own: None, ..same },
        }
    }
}
