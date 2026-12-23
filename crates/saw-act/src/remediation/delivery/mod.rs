//! What a commit that delivered a confirmed payload brought with it, read from the history.

mod brought;
mod carriers;
mod mentions;
mod merge_additions;
mod merge_sweeps;
mod ordered;
mod path_history;
mod tree_paths;

pub use brought::{Brought, Origin, born_at_merge, brought_by, brought_by_each, origin_of};
pub use carriers::{add_first_carriers, first_carriers};
pub use mentions::{MENTIONS_COUNTED, files_naming};
pub use merge_additions::merge_that_alone_brought;
pub use merge_sweeps::{
    MergeSweeps, UNREAD, UNRESOLVED, confirmed_commits, confirmed_for_removal, delivery_subtree, sweep_merges, swept_by,
};
pub use ordered::Ordered;
pub use path_history::{MAX_PATH_HISTORY, came_after, commits_carrying, commits_carrying_within, history_of, history_within};
pub use saw_git::merge::Unread;
