//! Replaces a commit that still carries the payload and moves every branch that reached it onto the
//! rebuilt history, capturing each tip before any ref moves.

pub mod branch_moves;
pub mod discarded;
pub mod replacement_commit;
pub mod recorded_author;
pub mod rewrite;

pub use branch_moves::{BranchHead, KeptWork, UnwindFailed, checkout_holding, is_dirty, point_branch_at, point_branches, restore_branches, uncommitted};
pub use discarded::discarded_delta;
pub use replacement_commit::replacement_commit;
pub use rewrite::{Refused, RewrittenCommit, rewrite_commit};
