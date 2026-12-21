//! `saw fix amend`: replacing the past commits that still carry a payload.

pub mod history;
pub mod plan;
mod outcome;

pub use outcome::{REWRITE_NOT_AVAILABLE, amend_operator_checkout};
