//! Renders a judgement for the operator: the terminal report, the JSON documents, the help and usage
//! text, and the progress events and scan words a run shows while it works.

pub mod advisory_database;
pub mod advisory_database_json;
pub mod advisory_update_json;
pub mod audit_report;
pub mod auth_output;
pub mod banner;
pub mod command_line;
pub mod doctor_report;
pub mod fix_report;
pub mod guard_output;
pub mod harden;
pub mod hook_messages;
pub mod investigation_output;
pub mod live_output;
pub mod progress_events;
pub mod push_messages;
pub mod scan_output;
pub mod standin_messages;
pub mod text_wrap;
