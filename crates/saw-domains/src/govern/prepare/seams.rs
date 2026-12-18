//! The answers this build gives where saw's check is not built yet: each leaves the decision to the
//! user and lets nothing in.

/// A rebase continued, or a command that stops in the middle of a merge or rebase.
pub const CONTINUES_A_REBASE: &str = "saw cannot yet check a command that continues or stops in the middle of a merge or rebase";

/// An apply of an update that stops in the middle of a merge or rebase.
pub const APPLIES_AN_UPDATE_LEFT_IN_PROGRESS: &str = "saw cannot yet apply an update that stops in the middle of a merge or rebase";
