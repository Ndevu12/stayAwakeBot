//! Decides how a confirmed finding is remediated and proves the fix safe, takes the payload out of
//! a checkout, its history and its git settings, and keeps the work it would have overwritten.

pub mod changes;
pub mod classify;
pub mod delivery;
pub mod file_history;
pub mod footprint;
pub mod git_settings;
pub mod installed;
pub mod kept_copies;
pub mod link_text;
pub mod linked_folders;
pub mod links_git_does_not_store;
pub mod live;
pub mod loader_fingerprints;
pub mod manifest;
pub mod oracle;
mod payload_lines;
pub mod preserve;
pub mod recovery_proof;
pub mod remedies;
pub mod seam;
pub mod stored_links;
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
