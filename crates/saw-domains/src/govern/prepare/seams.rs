//! The answers this build gives where saw's check is not built yet: each leaves the decision to the
//! user and lets nothing in.

/// A rebase continued, or a command that stops in the middle of a merge or rebase.
pub const CONTINUES_A_REBASE: &str = "saw cannot yet check a command that continues or stops in the middle of a merge or rebase";
/// A command the stand-in sends for an option, setting or environment it names.
pub const NAMED_FOR_WHAT_IT_NAMES: &str = "saw cannot yet check a command it sends for what it names";
/// A folder whose commits are signed.
pub const SIGNS_ITS_COMMITS: &str = "saw cannot yet check a command in a folder that signs its commits";
