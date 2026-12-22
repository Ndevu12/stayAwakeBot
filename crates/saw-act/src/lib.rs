//! Carries out what a judgement decides: removal, repair and prevention.

pub mod agent_approvals;
pub mod amend;
pub mod change_record;
pub mod config_file;
pub mod editor_controls;
pub mod fix;
#[cfg(unix)]
pub mod hold_aside;
#[cfg(unix)]
pub mod host_denial;
pub mod live_code_stop;
pub mod pull_request;
#[cfg(unix)]
mod marked_name;
mod pass_stopped;
pub mod remediation;
pub mod remediator;
#[cfg(unix)]
pub mod remove_kit;

pub use pass_stopped::PassStopped;
