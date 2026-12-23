//! Finds the SAW Guard gate in a repository's workflows by the action it uses, grades how its pin
//! and configuration hold up and whether it is current, and keeps its drift issue in step.

pub mod check;
pub mod config;
pub mod constants;
pub mod drift;
pub mod freshness;
pub mod jobs;
pub mod local_files;
pub mod refs;
pub mod remote;
pub mod value_text;
pub mod workflows;
pub mod worm_gate;

pub use check::{check_local, check_remote, GateReading};
pub use config::{grade_config, GateConfig};
pub use drift::{drift_one, IssueTracker};
pub use freshness::{latest_saw_guard, LatestSawGuard};
pub use refs::{classify_pin, find_saw_guard, find_saw_guard_refs, Pin, SawGuardRef};
pub use remote::{probe_remote_gate, GateProbe};
pub use workflows::Workflows;
pub use worm_gate::{find_worm_gate, WormGate};
