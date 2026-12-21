//! Replaces a commit that still carries the payload and moves every branch that reached it onto the
//! rebuilt history, capturing each tip before any ref moves.

pub mod branch_moves;
pub mod discarded;
pub mod rewrite;

pub use branch_moves::{BranchHead, UnwindFailed, checkout_holding, point_branch_at, point_branches, restore_branches};
pub use discarded::discarded_delta;
pub use rewrite::{Refused, rewrite_commit};
