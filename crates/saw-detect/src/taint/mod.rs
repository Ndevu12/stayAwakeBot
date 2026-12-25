//! Finds code that conceals a payload and then runs it, and code that wipes the user's files: the
//! decode-then-run dropper, the forms that run code built at run time, and the home-folder wipe.
//! `vocabulary` holds what is looked for, `flow` and `rebinding` the primitives, and `dropper` and
//! `destructive` the entry points.

pub(crate) mod comment_runs;
pub mod destructive;
pub mod dropper;
pub mod dynamic_exec;
pub mod flow;
mod rebinding;
pub mod remote_loader;
pub mod scrub;
pub(crate) mod text_places;
pub mod vocabulary;

pub use destructive::{WipeVerdict, detect_destructive};
pub use dropper::detect_dropper;
pub use dynamic_exec::has_corroborated_dynamic_exec;
pub use remote_loader::detect_remote_loader;
pub use scrub::scrubbed;
