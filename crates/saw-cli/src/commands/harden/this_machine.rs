//! The steps of `saw harden` run on this machine: its processes, its folders and saw's records.

use std::path::{Path, PathBuf};

use saw_act::PassStopped;
use saw_act::host_denial::{DenialActs, apply_one, remove_one};
use saw_act::{agent_approvals, editor_controls};
use saw_domains::host::host_artifacts::{HostFacts, global_folders};
use saw_domains::host::live_code::LiveCodeFinder;
use saw_domains::host::live_processes::check_live_processes;
use saw_domains::host::outcome::{CheckOutcome, CheckStopped, run_probe};
use saw_engine::policy::Policy;
use saw_model::agent_approvals::{AgentsCorrected, AgentsTakenBack};
use saw_model::editor_controls::{EditorsCorrected, EditorsTakenBack};
use saw_model::harden::{HooksSettled, LiveCodeStop, WatchSettled, WatchTakenBack};
use saw_model::host_denials::DenialOutcome;
use saw_platform::env::Environment;
use saw_platform::host_denial::{HostRights, platform_supported};
use saw_platform::processes::snapshot;
use saw_platform::sandbox::stores::Stores;
use saw_platform::watch::schedule;
use saw_utils::local_time::Now;

use crate::commands::watch::on_this_machine::with_watch_placing;

use super::agent_rules::AgentCheck;
use super::editor_rules::EditorCheck;
use super::kit_rules::KitCheck;
use super::live_code::stop_live_code_here;
use super::git_hooks::{hooks_run_saw, saws_hooks_altered, settle_git_hooks};
use super::watch_schedule::{settle_watch, take_watch_back};
use super::own_command::saw_through_sudo;
use super::steps::{PutInPlaceSteps, TakeBackSteps};

/// This machine, seen through one environment at one time.
pub struct ThisMachine<'a> {
    pub environment: &'a Environment,
    pub stores: Stores<'a>,
    pub acts: DenialActs<'a>,
    /// The host policy whose signatures judge running code, or why it could not be read.
    pub policy: Result<Policy, String>,
}

impl<'a> ThisMachine<'a> {
    /// See this machine through an environment, with the host's rights and the time.
    pub fn new(environment: &'a Environment, rights: &'a HostRights<'a>, now: &'a Now) -> ThisMachine<'a> {
        let stores = Stores::new(environment);
        let acts = DenialActs { rights, kits: &KitCheck, now, capture_dir: stores.captured(), hold_record: stores.held_aside() };
        let policy = match crate::commands::audit::host_policy(environment) {
            Ok(Ok(policy)) => Ok(policy),
            Ok(Err(notices)) => Err(notices.join(" ")),
            Err(error) => Err(error.to_string()),
        };
        ThisMachine { environment, stores, acts, policy }
    }

    fn global_folders(&self) -> Vec<PathBuf> {
        let working = std::env::current_dir().unwrap_or_default();
        global_folders(&HostFacts::of_this_host(self.environment.clone(), working))
    }
}

/// Examine every running process for code with no file behind it, under the host policy's signatures.
pub fn examine_running_processes(policy: &Result<Policy, String>) -> CheckOutcome {
    run_probe(
        "running processes",
        || {
            let policy = policy.as_ref().map_err(|error| CheckStopped { kind: "SignatureError".into(), message: error.clone() })?;
            let mut finder = LiveCodeFinder::for_this_host(policy.signatures());
            check_live_processes(&snapshot(), |taken| finder.find(taken))
        },
        None,
        false,
    )
}

impl PutInPlaceSteps for ThisMachine<'_> {
    fn supported(&self) -> bool {
        platform_supported()
    }
    fn examine_live_code(&self) -> CheckOutcome {
        examine_running_processes(&self.policy)
    }
    fn stop_live_code(&self) -> LiveCodeStop {
        match &self.policy {
            Ok(policy) => stop_live_code_here(self.environment, policy, self.acts.now),
            Err(error) => LiveCodeStop::Failed(format!("SignatureError: {error}")),
        }
    }
    fn folders(&self) -> Vec<PathBuf> {
        self.global_folders()
    }
    fn apply(&self, folder: &Path) -> Result<DenialOutcome, PassStopped> {
        apply_one(&self.acts, folder)
    }
    fn settle_hooks(&self) -> Option<HooksSettled> {
        settle_git_hooks(self.environment)
    }
    fn settle_watch(&self) -> Option<WatchSettled> {
        Some(with_watch_placing(self.environment, |placing| settle_watch(placing, &self.environment.home())))
    }
    fn watch_supported(&self) -> bool {
        schedule::supported()
    }
    fn settle_editors(&self) -> Option<EditorsCorrected> {
        editor_controls::put_in_place(&EditorCheck { environment: self.environment }, &self.stores).ok()
    }
    fn settle_agents(&self) -> Option<AgentsCorrected> {
        agent_approvals::put_in_place(&AgentCheck { environment: self.environment }, &self.stores).ok()
    }
    fn hooks_altered(&self) -> bool {
        saws_hooks_altered(self.environment)
    }
    fn hooks_run_saw(&self) -> bool {
        hooks_run_saw(self.environment)
    }
    fn sudo_saw(&self) -> String {
        saw_through_sudo()
    }
}

impl TakeBackSteps for ThisMachine<'_> {
    fn supported(&self) -> bool {
        platform_supported()
    }
    fn take_watch_back(&self) -> Option<WatchTakenBack> {
        Some(with_watch_placing(self.environment, take_watch_back))
    }
    fn take_editors_back(&self) -> Option<EditorsTakenBack> {
        editor_controls::take_back(&self.stores).ok()
    }
    fn take_agents_back(&self) -> Option<AgentsTakenBack> {
        agent_approvals::take_back(&self.stores).ok()
    }
    fn folders(&self) -> Vec<PathBuf> {
        self.global_folders()
    }
    fn remove(&self, folder: &Path) -> DenialOutcome {
        remove_one(&self.acts, folder)
    }
    fn sudo_saw(&self) -> String {
        saw_through_sudo()
    }
}
