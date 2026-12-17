//! What each step of `saw harden` and `saw harden --take-back` found, handed to the report.

use crate::agent_approvals::{AgentsCorrected, AgentsTakenBack};
use crate::editor_controls::{EditorsCorrected, EditorsTakenBack};
use crate::host_denials::DenialOutcome;

/// The run put every control it could in place.
pub const IN_PLACE: u8 = 0;
/// The run left live code running.
pub const LIVE_CODE_LEFT: u8 = 1;
/// The run cannot place controls on this system.
pub const NOT_ON_THIS_PLATFORM: u8 = 2;
/// The run left a control out of place.
pub const CONTROLS_INCOMPLETE: u8 = 3;

/// Why asking for the administrator to stop live code got no further.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asking {
    NotAnAdministrator,
    NotAvailable,
    Other,
}

/// What stopping the live code found did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveCodeEnding {
    pub finished: bool,
    pub matched: bool,
    pub survived: bool,
    pub frozen_left: bool,
    pub refused: bool,
    pub cannot_reach_the_machines_root: bool,
    pub asking: Asking,
    pub left_unidentified: bool,
    pub quiet: bool,
}

/// What the stop step gave: nothing to stop, an ending, or why the stop itself failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveCodeStop {
    NoneFound,
    Ended(LiveCodeEnding),
    Failed(String),
}

/// What settling saw's git hooks did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HooksSettled {
    pub settled: bool,
    pub changed: bool,
    pub repaired: bool,
    pub may_not_run: Option<String>,
}

/// What putting the `saw watch` schedule in place did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchSettled {
    pub settled: bool,
    pub replaced: bool,
    pub changed: bool,
    pub problem: bool,
}

/// What taking the `saw watch` schedule back did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchTakenBack {
    Removed,
    NothingToRemove,
    Left,
}

/// Everything `saw harden` found, in the order it ran, past the live-code gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutInPlace {
    pub stop: LiveCodeStop,
    pub outcomes: Vec<DenialOutcome>,
    pub hooks: Option<HooksSettled>,
    pub watch: Option<WatchSettled>,
    pub watch_supported: bool,
    pub editors: Option<EditorsCorrected>,
    pub agents: Option<AgentsCorrected>,
    pub hooks_altered: bool,
    pub hooks_run_saw: bool,
}

/// Everything `saw harden --take-back` found, in the order it ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TakenBack {
    pub watch: Option<WatchTakenBack>,
    pub editors: Option<EditorsTakenBack>,
    pub agents: Option<AgentsTakenBack>,
    pub outcomes: Vec<DenialOutcome>,
}
