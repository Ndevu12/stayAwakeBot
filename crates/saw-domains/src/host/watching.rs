//! Reports whether `saw watch` is still in place, whether it stopped without being told to, and
//! what it found that is not dealt with.

use super::document::WHAT_A_CLEAN_AUDIT_MEANS;
use super::models::HygieneIssue;
use super::outcome::CheckStopped;

pub const STOPPED_ID: &str = "self-check-stopped";
pub const CAME_BACK_ID: &str = "self-check-code-came-back";
pub const NOT_STOPPED_ID: &str = "self-check-code-not-stopped";

/// What the scheduled item that runs `saw watch` is to saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleState {
    Pristine,
    Altered,
    Absent,
    Unreadable,
}

/// A kind of matter the watcher still has open for the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenMatter {
    CameBack,
    NotStopped,
    NotChecking,
    NotShown,
}

/// What the self-check reads: the schedule, and the watcher's record with any acknowledgement
/// applied. Each answer is an error when it cannot be read.
pub trait WatchSources {
    /// Tell whether this system can schedule the watcher. Returns the answer.
    fn supported(&self) -> Result<bool, CheckStopped>;
    /// Tell whether the watcher was put in place. Returns the answer.
    fn placed(&self) -> Result<bool, CheckStopped>;
    /// Read what the scheduled item is to saw. Returns its state.
    fn verdict(&self) -> Result<ScheduleState, CheckStopped>;
    /// Tell whether the scheduled watcher is running. Returns the answer.
    fn running(&self) -> Result<bool, CheckStopped>;
    /// List what the watcher still has open. Takes whether the schedule is held. Returns the kinds.
    fn open_matters(&self, held: bool) -> Result<Vec<OpenMatter>, CheckStopped>;
}

fn issue(id: &str, title: &str, detail: &str, remediation: &str) -> HygieneIssue {
    HygieneIssue { reference: Some(WHAT_A_CLEAN_AUDIT_MEANS.to_string()), ..HygieneIssue::new(id, "warning", title, detail, remediation) }
}

/// Report a check this machine was set to make and is no longer making, and what its watcher found
/// that is not dealt with. Takes the sources it reads. Returns the issues, or what stopped a source
/// from being read.
pub fn check_self_check(sources: &dyn WatchSources) -> Result<Vec<HygieneIssue>, CheckStopped> {
    if !sources.supported()? {
        return Ok(Vec::new());
    }
    let state = if sources.placed()? { Some(sources.verdict()?) } else { None };
    let held = state == Some(ScheduleState::Pristine) && sources.running()?;
    let kinds = sources.open_matters(held)?;
    let mut issues = match state {
        Some(state) if !held => vec![schedule_issue(state)],
        _ => Vec::new(),
    };
    if kinds.contains(&OpenMatter::NotChecking) {
        issues.push(issue(
            STOPPED_ID,
            "`saw watch` stopped running",
            "It is in place but has not run recently.",
            "Run `saw watch stop`, then `saw watch`.",
        ));
    }
    if kinds.contains(&OpenMatter::CameBack) {
        issues.push(issue(
            CAME_BACK_ID,
            "Code stopped here before came back",
            "It is running again and has not been dealt with.",
            "Run `saw harden`, then `saw audit` to find what brings it back.",
        ));
    }
    if kinds.contains(&OpenMatter::NotStopped) {
        issues.push(issue(
            NOT_STOPPED_ID,
            "Code running on this machine could not be stopped",
            "`saw watch` found it and could not end it.",
            "Run `saw harden`.",
        ));
    }
    Ok(issues)
}

/// Report a scheduled check that is not held. Takes what the scheduled item is to saw. Returns the
/// issue.
fn schedule_issue(state: ScheduleState) -> HygieneIssue {
    if state == ScheduleState::Pristine {
        return issue(STOPPED_ID, "`saw watch` stopped running", "It is in place but is not running.", "Run `saw watch`.");
    }
    issue(STOPPED_ID, "`saw watch` is gone", "It was put in place, and what runs it is no longer there.", "Run `saw watch`.")
}
