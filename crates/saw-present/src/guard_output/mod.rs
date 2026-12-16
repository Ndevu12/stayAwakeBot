//! Writes `saw guard`'s reports: each repository's gate and drift outcome, the sweep-board tags,
//! the closing counts and the drift JSON document.

pub mod check;
pub mod drift;

pub use check::{check_board_tag, check_summary, render_status};
pub use drift::{drift_board_tag, drift_document, drift_summary, render_drift};

use saw_utils::program_text::split_lines;

/// Colours a guard report's text by what it established, when colour is on.
pub(crate) struct Painter {
    pub on: bool,
}

impl Painter {
    /// Colour an established positive.
    pub fn ok(&self, text: &str) -> String {
        check::painted(text, "ok", self.on)
    }

    /// Colour what needs acting on.
    pub fn warn(&self, text: &str) -> String {
        check::painted(text, "warning", self.on)
    }

    /// Colour a scoped negative or a nudge.
    pub fn dim(&self, text: &str) -> String {
        check::painted(text, "info", self.on)
    }
}

/// Name one or several repositories.
pub fn plural(count: usize) -> &'static str {
    if count == 1 { "repository" } else { "repositories" }
}

/// Indent each line of a repository's report under its sweep line.
pub fn indented(text: &str) -> String {
    split_lines(text).iter().map(|line| format!("    {line}")).collect::<Vec<_>>().join("\n")
}
