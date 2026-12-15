//! Writes a scan report for the operator. Every writer reads the verdict and the counts from the
//! report; none works them out again.

mod branches;
pub mod dependency_block;
mod evidence;
mod host_note;
pub mod json;
mod location;
pub mod markdown;
mod notes;
mod order;
mod redaction;
mod safe;
pub mod sarif;
pub mod terminal;
mod words;
