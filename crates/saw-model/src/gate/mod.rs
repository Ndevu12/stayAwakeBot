//! What `saw guard` establishes about a repository's SAW Guard gate, what its drift check did, and
//! what setting it up plans and does.

pub mod drift;
pub mod setup;
pub mod status;

pub use drift::{DriftOutcome, DriftState, IssueAction, IssueNumber};
pub use setup::{SetupAction, SetupPlan, SetupProposal, SetupResult, WorkflowChange, SETUP_BRANCH};
pub use status::{FoundGate, Freshness, FreshnessState, GateConfig, GradedStep, GuardStatus, Mechanism, Pin, RequirementUnread, UnreadFile};
