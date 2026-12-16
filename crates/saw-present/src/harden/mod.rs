//! The lines `saw harden` prints.

mod put_in_place;
mod take_back;

pub use put_in_place::{NOT_ON_THIS_SYSTEM, live_check_refused, put_in_place_report};
pub use take_back::take_back_report;

use saw_model::agent_approvals::{AgentsCorrected, AgentsTakenBack};
use saw_model::editor_controls::EditorsTakenBack;

/// The line printed when `--ide` comes without `--take-back`.
pub const IDE_WITHOUT_TAKE_BACK: &str = "--ide goes with --take-back: `saw harden --take-back --ide`.";
/// The watcher's record could not take `saw harden`'s acknowledgement.
pub const NOT_ACKNOWLEDGED: &str =
    "The watcher could not record that what it found has been dealt with, so it will keep reminding you. Run `saw watch status`.";
/// Code came back or kept running while the run ran.
pub const CAME_BACK_DURING: &str =
    "Code came back or kept running while saw harden ran. Run `saw harden` again, then `saw audit` to find what brings it back.";
/// The run went through sudo, so the watcher's record is another account's to settle.
pub const SETTLE_WITHOUT_SUDO: &str = "Run `saw harden` again without sudo to mark what the watcher found as dealt with.";

const EDITORS_GIVEN_BACK: &str =
    "The editor settings saw changed are back as they were. `saw watch` leaves them until you run `saw harden` again.";
pub(crate) const EDITORS_KEPT: &str = "An editor setting was left as it is. Run `saw audit`.";
const EDITORS_NOT_BACK: &str = "An editor setting saw changed could not be put back. Run `saw harden --take-back` again.";
const EDITORS_NOT_LOOKED_UP: &str =
    "The editor settings saw changed could not be looked up, so they were left as they are. Run `saw audit`.";

const AGENTS_FIXED: &str = "An AI agent here could run commands without asking. That is now off.";
const AGENTS_STUCK: &str = "An AI agent here still runs commands without asking. Run `saw audit`.";
const AGENTS_NOT_BACK: &str = "An AI agent setting saw changed could not be put back. Run `saw harden --take-back` again.";
const AGENTS_NOT_LOOKED_UP: &str =
    "The AI agent settings saw changed could not be looked up, so they were left as they are. Run `saw audit`.";

/// Name what `saw harden` is doing while it works.
pub fn harden_working_label(take_back: bool) -> &'static str {
    if take_back { "taking saw's controls back…" } else { "putting saw's controls in place…" }
}

/// Write the report of giving the editor controls back.
pub fn editors_given_back_report(back: Option<&EditorsTakenBack>) -> String {
    let Some(back) = back.filter(|back| !back.unreadable_record) else { return EDITORS_NOT_LOOKED_UP.into() };
    if !back.failed.is_empty() {
        return EDITORS_NOT_BACK.into();
    }
    if back.kept.is_empty() { EDITORS_GIVEN_BACK.into() } else { format!("{EDITORS_GIVEN_BACK}\n\n{EDITORS_KEPT}") }
}

/// List the lines withdrawing the agents' risky approvals adds to the report of `saw harden`.
pub fn agents_settled_lines(settled: Option<&AgentsCorrected>) -> Vec<&'static str> {
    let mut lines = Vec::new();
    if settled.is_some_and(AgentsCorrected::changed) {
        lines.push(AGENTS_FIXED);
    }
    if !settled.is_some_and(AgentsCorrected::settled) {
        lines.push(AGENTS_STUCK);
    }
    lines
}

/// Give the line putting the agents' approvals back adds to the report of `saw harden --take-back`.
pub fn agents_taken_back_line(back: Option<&AgentsTakenBack>) -> Option<&'static str> {
    match back {
        None => Some(AGENTS_NOT_LOOKED_UP),
        Some(back) if back.unreadable_record => Some(AGENTS_NOT_LOOKED_UP),
        Some(back) if !back.failed.is_empty() => Some(AGENTS_NOT_BACK),
        Some(_) => None,
    }
}
