//! `saw fix amend`: replacing the past commits that still carry a payload.

pub mod branch_delivery;
mod gates;
pub mod history;
pub mod plan;
pub mod rewrite;
mod outcome;
mod still_committed;

pub use gates::GithubReach;
pub use outcome::{AmendReads, AmendRepository, amend_history, amend_repository};
