//! Decides how a confirmed finding is remediated, proves a computed fix safe, strips a footprint
//! from a file's text, asks whether content still carries a payload, and removes from a checkout
//! what a confirmed finding names, including a git setting that runs a program, and keeps the
//! operator's uncommitted work and the history that brought a payload in view.

pub mod changes;
pub mod classify;
pub mod delivery;
pub mod file_history;
pub mod footprint;
pub mod git_settings;
pub mod installed;
pub mod kept_copies;
pub mod live;
pub mod loader_fingerprints;
pub mod manifest;
pub mod oracle;
mod payload_lines;
pub mod preserve;
pub mod recovery_proof;
pub mod remedies;
pub mod seam;
pub mod writeback;

pub use classify::classify_recovery;
pub use file_history::{FileHistory, RepositoryHistory};
pub use loader_fingerprints::{LoaderFingerprints, carries_payload};
pub use payload_lines::{is_concealment, is_packed_line, line_is_pure_payload};
pub use recovery_proof::{file_extension, recovery_diff, safe_to_recover};
pub use remedies::{ClassifyError, Manual, Recovery, Remedy, Suggested};
pub use seam::{has_concealment_seam, is_subsequence, seam_strip};
pub use changes::{Change, ChangeAction, ChangeError, plan};
pub use writeback::{apply_recovery, apply_suggested};
