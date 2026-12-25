//! Writes a scan report for the operator. Every writer reads the verdict and the counts from the
//! report; none works them out again.

pub mod alerts;
mod allowlist;
mod base;
mod branches;
pub mod delivery;
pub mod dependency_block;
mod evidence;
mod host_note;
pub mod json;
mod location;
pub mod markdown;
mod notes;
mod order;
pub mod progress_words;
mod redaction;
mod safe;
pub mod sarif;
pub mod target_line;
pub mod terminal;
pub(crate) mod words;
pub use words::described;
