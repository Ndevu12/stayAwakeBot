//! Carries out what a judgement decides: removal, repair and prevention.

pub mod agent_approvals;
pub mod change_record;
pub mod config_file;
pub mod editor_controls;
mod pass_stopped;

pub use pass_stopped::PassStopped;
