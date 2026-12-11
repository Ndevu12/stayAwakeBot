//! Writes a scan report for the operator. Every writer reads the verdict and the counts from the
//! report; none works them out again.

mod branches;
mod evidence;
mod host_note;
mod location;
mod notes;
mod order;
mod safe;
pub mod terminal;
mod words;
