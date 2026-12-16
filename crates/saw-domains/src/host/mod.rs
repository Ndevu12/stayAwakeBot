//! What saw reads on the developer's own machine: the types every host check returns, the audit
//! document assembled from them, and the checks themselves.

pub mod agents;
pub mod app_bundle;
pub mod app_data;
pub mod audit;
pub mod autorun;
pub mod coverage;
pub mod credentials;
pub mod document;
pub mod editor;
pub mod editors;
pub mod global_install_tree;
pub mod host_artifacts;
pub mod live_code;
pub mod live_processes;
pub mod mechanism;
pub mod models;
pub mod os_service;
pub mod outcome;
pub mod path_wording;
pub mod remote;
pub mod risky_commands;
pub mod runner;
pub mod saws_records;
pub mod seen_running;
pub mod staging_kit;
pub mod verify_folder;
pub mod watch_alerts;
pub mod watch_on_this_machine;
pub mod watching;
