//! The icons that start a line and say what it established: the one place a glyph is written.

/// An established positive: installed, already guarded, scanned clean.
pub const OK: &str = "\u{2713}";
/// Act now, ahead of everything else. The same width as `WARNING`.
pub const CRITICAL: &str = "\u{26a0}";
/// Act now.
pub const WARNING: &str = "\u{26a0}";
/// A scoped negative or a nudge. Not an all-clear.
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

/// The frames a spinner turns through while work it covers runs, in order.
pub const SPINNER_FRAMES: [&str; 10] = ["\u{280b}", "\u{2819}", "\u{2839}", "\u{2838}", "\u{283c}", "\u{2834}", "\u{2826}", "\u{2827}", "\u{2807}", "\u{280f}"];
