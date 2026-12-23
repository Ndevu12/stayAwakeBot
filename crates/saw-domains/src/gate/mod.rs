//! Finds the SAW Guard gate in a repository's workflows by the action it uses, grades how its pin
//! and configuration hold up and whether it is current, keeps its drift issue in step, and plans the
//! change that installs or updates it.

pub mod check;
pub mod committed_files;
pub mod config;
pub mod constants;
pub mod drift;
pub mod freshness;
pub mod jobs;
pub mod local_files;
pub mod moved_exactly;
pub mod own_file;
pub mod pin_rewrite;
pub mod refs;
pub mod release_pin;
pub mod remote;
pub mod setup_plan;
pub mod value_text;
pub mod workflow_text;
pub mod workflows;
pub mod worm_gate;

pub use check::{check_local, check_remote, GateReading};
pub use committed_files::CommittedFiles;
pub use config::{grade_config, GateConfig};
pub use drift::{drift_one, IssueTracker};
pub use freshness::{latest_saw_guard, LatestSawGuard};
pub use refs::{classify_pin, find_saw_guard, find_saw_guard_refs, Pin, SawGuardRef};
pub use release_pin::{resolve_pin, ReleasePin, Unresolved};
pub use remote::{probe_remote_gate, GateProbe};
pub use setup_plan::{plan_refusal, plan_setup, GateWanted};
pub use workflows::Workflows;
pub use worm_gate::{find_worm_gate, WormGate};
