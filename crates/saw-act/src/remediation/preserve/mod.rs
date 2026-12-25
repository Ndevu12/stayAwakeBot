//! Put the operator's uncommitted work on a local branch of its own, once it is clean.

mod branch;
mod preserved;
mod shown_for_another_name;
mod snapshot;
mod staging;

pub use branch::{Named, branch, preserve};
pub use preserved::{BRANCH_PREFIX, MAX_SAVED_BYTES, MESSAGE, NO_IDENTITY, Preserved};
pub use snapshot::{Checkout, Snapshot, can_hold, capture, uncommitted, working_tree_unlisted};

/// Tell whether a file's bytes confirm a payload, given its bytes, its stored path and whether it is a link.
pub type Confirms<'c> = &'c dyn Fn(&[u8], &[u8], bool) -> bool;
