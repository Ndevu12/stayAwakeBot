//! `saw fix amend`: replacing the past commits that still carry a payload.

pub mod branch_delivery;
mod gates;
pub mod history;
pub mod plan;
pub mod rewrite;
mod outcome;

pub use gates::GithubReach;
pub use outcome::{REWRITE_NOT_AVAILABLE, amend_operator_checkout};
