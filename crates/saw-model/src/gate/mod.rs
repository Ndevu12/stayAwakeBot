//! What `saw guard` establishes about a repository's SAW Guard gate, and what its drift check did.

pub mod drift;
pub mod status;

pub use drift::{DriftOutcome, DriftState, IssueAction, IssueNumber};
pub use status::{FoundGate, Freshness, FreshnessState, GateConfig, GradedStep, GuardStatus, Mechanism, Pin, RequirementUnread, UnreadFile};
