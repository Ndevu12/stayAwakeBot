//! The steps of `saw harden` and `saw harden --take-back`, in main's order, and the two runs that
//! take them one after another.

use std::path::{Path, PathBuf};

use saw_act::PassStopped;
use saw_domains::host::models::PROCESSES_NOT_READABLE_ID;
use saw_domains::host::outcome::{CheckOutcome, CheckState};
use saw_model::agent_approvals::{AgentsCorrected, AgentsTakenBack};
use saw_model::editor_controls::{EditorsCorrected, EditorsTakenBack};
use saw_model::harden::{HooksSettled, LIVE_CODE_LEFT, LiveCodeStop, NOT_ON_THIS_PLATFORM, PutInPlace, TakenBack, WatchSettled, WatchTakenBack};
use saw_model::host_denials::DenialOutcome;
use saw_present::harden::{NOT_ON_THIS_SYSTEM, live_check_refused, put_in_place_report, take_back_report};

const LIVE_CODE_ID: &str = "live-obfuscated-process";

/// Each step `saw harden` takes, in the order it takes them.
pub trait PutInPlaceSteps {
    fn supported(&self) -> bool;
    fn examine_live_code(&self) -> CheckOutcome;
    fn stop_live_code(&self) -> LiveCodeStop;
    fn folders(&self) -> Vec<PathBuf>;
    fn apply(&self, folder: &Path) -> Result<DenialOutcome, PassStopped>;
    fn settle_hooks(&self) -> Option<HooksSettled>;
    fn settle_watch(&self) -> Option<WatchSettled>;
    fn watch_supported(&self) -> bool;
    fn settle_editors(&self) -> Option<EditorsCorrected>;
    fn settle_agents(&self) -> Option<AgentsCorrected>;
    fn hooks_altered(&self) -> bool;
    fn hooks_run_saw(&self) -> bool;
    /// The command that runs this saw through sudo.
    fn sudo_saw(&self) -> String;
}

/// Each step `saw harden --take-back` takes, in the order it takes them.
pub trait TakeBackSteps {
    fn supported(&self) -> bool;
    fn take_watch_back(&self) -> Option<WatchTakenBack>;
    fn take_editors_back(&self) -> Option<EditorsTakenBack>;
    fn take_agents_back(&self) -> Option<AgentsTakenBack>;
    fn folders(&self) -> Vec<PathBuf>;
    fn remove(&self, folder: &Path) -> DenialOutcome;
    fn sudo_saw(&self) -> String;
}

/// Put every control in place after the running processes were examined and any live code met
/// was stopped, giving the exit status and the report, or what stopped the pass.
pub fn put_in_place(steps: &dyn PutInPlaceSteps) -> Result<(u8, String), PassStopped> {
    if !steps.supported() {
        return Ok((NOT_ON_THIS_PLATFORM, NOT_ON_THIS_SYSTEM.into()));
    }
    let examined = steps.examine_live_code();
    if examined.state == CheckState::Blocked {
        return Ok((LIVE_CODE_LEFT, live_check_refused(Some(examined.reason.as_deref().unwrap_or_default()))));
    }
    if examined.issues.iter().any(|issue| issue.id == PROCESSES_NOT_READABLE_ID) {
        return Ok((LIVE_CODE_LEFT, live_check_refused(None)));
    }
    let stop = if examined.issues.iter().any(|issue| issue.id == LIVE_CODE_ID) { steps.stop_live_code() } else { LiveCodeStop::NoneFound };
    let outcomes = steps.folders().iter().map(|folder| steps.apply(folder)).collect::<Result<Vec<_>, _>>()?;
    let hooks = steps.settle_hooks();
    let watch = steps.settle_watch();
    let editors = steps.settle_editors();
    let agents = steps.settle_agents();
    let watch_supported = steps.watch_supported();
    let (hooks_altered, hooks_run_saw) = (steps.hooks_altered(), steps.hooks_run_saw());
    let run = PutInPlace { stop, outcomes, hooks, watch, watch_supported, editors, agents, hooks_altered, hooks_run_saw };
    Ok(put_in_place_report(&run, &steps.sudo_saw()))
}

/// Take back every control `saw harden` placed, and only those, giving the exit status and the
/// report.
pub fn take_back(steps: &dyn TakeBackSteps) -> (u8, String) {
    if !steps.supported() {
        return (NOT_ON_THIS_PLATFORM, NOT_ON_THIS_SYSTEM.into());
    }
    let watch = steps.take_watch_back();
    let editors = steps.take_editors_back();
    let agents = steps.take_agents_back();
    let outcomes = steps.folders().iter().map(|folder| steps.remove(folder)).collect();
    take_back_report(&TakenBack { watch, editors, agents, outcomes }, &steps.sudo_saw())
}
