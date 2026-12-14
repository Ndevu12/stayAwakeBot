//! Renders a judgement for the operator: the terminal report, the JSON documents, the help and usage
//! text, and the live output and progress events a run writes while it works.

pub mod advisory_database;
pub mod advisory_database_json;
pub mod advisory_update_json;
pub mod command_line;
pub mod live_output;
pub mod progress_events;
pub mod scan_output;
pub mod text_wrap;
