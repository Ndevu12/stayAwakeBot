//! The icons that start a line and say what it established: the one place a glyph is written.

/// An established positive: installed, already guarded, scanned clean.
pub const OK: &str = "\u{2713}";
/// Act now, ahead of everything else; as wide as `WARNING` on purpose.
pub const CRITICAL: &str = "\u{26a0}";
/// Act now.
pub const WARNING: &str = "\u{26a0}";
/// A scoped negative or a nudge, never an all-clear.
pub const INFO: &str = "\u{2022}";
/// The check could not be run or completed: not fine, not act now.
pub const UNKNOWN: &str = "?";
/// An operation failed, or a required thing is absent.
pub const FAIL: &str = "\u{2717}";
/// A labelled follow-on line: `→ fix  `, `→ details: `.
pub const DETAIL: &str = "\u{2192}";
/// A separator between pieces of metadata.
pub const META: &str = "\u{b7}";

/// Every icon, in main's order.
pub const ALL: [&str; 8] = [OK, CRITICAL, WARNING, INFO, UNKNOWN, FAIL, DETAIL, META];
