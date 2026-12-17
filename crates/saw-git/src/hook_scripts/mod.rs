//! The hook scripts saw installs into a repository, written as main writes them, and the telling of
//! one in a hooks folder: whether a script claims to be saw's, and whether it is exactly a script
//! saw or an earlier saw wrote.

mod exec_bit;
mod pieces;
mod recognising;
mod runnable;
mod verdict;
mod writing;

pub use exec_bit::honours_exec_bit;
pub use recognising::{claims_to_be_saws, event_of, is_exactly_saws, saw_command};
pub use runnable::copies_that_cannot_run;
pub use verdict::{HookVerdict, is_saws_hook_file, verdict};
pub use writing::{render, render_earlier};

/// The marker the header line of every hook script saw installs carries.
pub const MARKER: &str = "stayawake-scan-on-clone";

/// The git events saw installs a hook script for.
pub const EVENTS: [&str; 4] = ["post-checkout", "post-merge", "post-rewrite", "pre-push"];
