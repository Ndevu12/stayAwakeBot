//! Finds the SAW Guard gate in a repository's workflows by the action it uses, grades how its pin
//! and configuration hold up, and reads a remote repository's workflows to find it.

pub mod config;
pub mod constants;
pub mod jobs;
pub mod python_text;
pub mod refs;
pub mod remote;

pub use config::{grade_config, GateConfig};
pub use refs::{classify_pin, find_saw_guard, find_saw_guard_refs, Pin, SawGuardRef};
pub use remote::{probe_remote_gate, GateProbe};
