//! Carries out a planned gate: written into the working tree, or proposed as one rolling pull request.

mod in_the_working_tree;
mod propose;
mod workflow_file;

pub use in_the_working_tree::write_workflow;
pub use propose::{Proposing, propose_workflow};
