//! What withdrawing the risky standing approvals of coding agents, or putting them back, did.

use std::path::PathBuf;

use saw_utils::encodings::surrogate_text::SurrogateText;

/// What one pass did to one agent's configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentState {
    Withdrawn,
    AlreadySafe,
    NotWritten,
}

impl AgentState {
    /// Name the state as saw's records and documents name it.
    pub fn name(self) -> &'static str {
        match self {
            AgentState::Withdrawn => "withdrawn",
            AgentState::AlreadySafe => "already-safe",
            AgentState::NotWritten => "not-written",
        }
    }
}

/// What one pass did to one agent's configuration, and the rules and keys or the reason behind it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentOutcome {
    pub name: String,
    pub path: PathBuf,
    pub state: AgentState,
    pub detail: String,
}

/// What withdrawing the agents' risky approvals did, one outcome per agent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentsCorrected {
    pub outcomes: Vec<AgentOutcome>,
}

impl AgentsCorrected {
    /// Tell whether every agent's configuration was left safe or made safe.
    pub fn settled(&self) -> bool {
        self.outcomes.iter().all(|outcome| outcome.state != AgentState::NotWritten)
    }

    /// Tell whether the pass withdrew anything.
    pub fn changed(&self) -> bool {
        self.outcomes.iter().any(|outcome| outcome.state == AgentState::Withdrawn)
    }
}

/// What putting the agents' approvals back did, each configuration named by the path its record holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentsTakenBack {
    pub restored: Vec<SurrogateText>,
    pub failed: Vec<SurrogateText>,
    pub unreadable_record: bool,
    pub record_not_updated: bool,
}

impl AgentsTakenBack {
    /// Tell whether every approval saw withdrew is back.
    pub fn done(&self) -> bool {
        self.failed.is_empty() && !self.unreadable_record
    }
}
