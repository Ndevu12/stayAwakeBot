//! Withdraws the risky standing approvals of coding agents, and puts them back, each write read back and recorded.

pub mod edits;
mod settle;
mod take_back;

use std::path::PathBuf;

use saw_model::agent_approvals::{AgentsCorrected, AgentsTakenBack};
use saw_platform::sandbox::stores::Stores;

pub use crate::PassStopped;

/// How an agent's configuration file is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentFormat {
    Json,
    Toml,
}

impl AgentFormat {
    /// Name the format as saw's records name it.
    pub fn name(self) -> &'static str {
        match self {
            AgentFormat::Json => "json",
            AgentFormat::Toml => "toml",
        }
    }
}

/// One coding agent on this machine and the configuration file holding what it may do unasked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentHere {
    pub name: String,
    pub config: PathBuf,
    pub format: AgentFormat,
}

/// What one agent's configuration grants without asking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grants {
    pub agent: AgentHere,
    pub approved: Vec<String>,
    pub asks_nothing: bool,
    pub unsandboxed: bool,
}

/// What the agents check knows of agent configurations, given by the caller that holds the check.
pub trait AgentRules {
    /// Grade every agent on this machine whose configuration can be read.
    fn standings(&self) -> Result<Vec<Grants>, PassStopped>;
    /// List the rules a configuration text approves, none for a text that cannot be graded.
    fn approved_in(&self, agent: &AgentHere, text: &str) -> Option<Vec<String>>;
    /// List, in lower case, every value a key holds anywhere in a configuration text.
    fn values_of(&self, agent: &AgentHere, text: &str, key: &str) -> Option<Vec<String>>;
    /// Tell whether a standing rule names a risky command or matches any command.
    fn withdraws(&self, rule: &str) -> Result<bool, PassStopped>;
}

/// Withdraw every risky standing approval on this machine and put back a missing approval step.
pub fn put_in_place(rules: &dyn AgentRules, stores: &Stores) -> Result<AgentsCorrected, PassStopped> {
    settle::settle(rules, &stores.agent_approvals())
}

/// Put back every standing approval saw withdrew.
pub fn take_back(stores: &Stores) -> Result<AgentsTakenBack, PassStopped> {
    take_back::take_back(&stores.agent_approvals())
}
