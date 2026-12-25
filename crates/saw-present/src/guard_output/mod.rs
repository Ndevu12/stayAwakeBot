//! Writes `saw guard`'s reports: each repository's gate, drift and setup outcome, the sweep-board tags,
//! the closing counts, the drift JSON document and the pull request that proposes a gate.

pub mod check;
pub mod drift;
pub mod setup;
pub mod setup_proposal;

pub use check::{check_board_tag, check_summary, render_status};
pub use drift::{drift_board_tag, drift_document, drift_summary, render_drift};
pub use setup::{render_setup, setup_board_tag, setup_incomplete, setup_summary};
pub use setup_proposal::setup_proposal;

use saw_utils::characters::is_line_boundary;
use saw_utils::encodings::surrogate_text::{SurrogateText, SurrogateTextBuilder};
use saw_utils::program_text::split_lines;
use saw_utils::safe_text::on_one_line;

pub(crate) const SAW_GUARD_NAME: &str = "SAW Guard";
pub(crate) const SAW_GUARD_ACTION: &str = "Ndevu12/SAW_GUARD";

/// Write untrusted text from a repository or from GitHub as part of a line.
pub(crate) fn shown(text: &str) -> String {
    on_one_line(&SurrogateText::from(text)).with_surrogates_replaced()
}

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

/// What to do about a release that could not be read.
pub const RELEASE_UNREAD: &str = "GitHub's release list could not be read. Check your connection or run `gh auth login`, then run this again.";

/// Name one or several repositories.
pub fn plural(count: usize) -> &'static str {
    if count == 1 { "repository" } else { "repositories" }
}

/// Indent each line of a repository's report under its sweep line.
pub fn indented(text: &str) -> String {
    split_lines(text).iter().map(|line| format!("    {line}")).collect::<Vec<_>>().join("\n")
}

/// Indent each line of a repository's report under its sweep line, the report's text kept as main
/// holds it, lines split as `str.splitlines` splits them.
pub fn indented_text(text: &SurrogateText) -> SurrogateText {
    if let Some(text) = text.as_str() {
        return SurrogateText::from(indented(text));
    }
    let points = text.code_points();
    let breaks_at = |at: usize| char::from_u32(points[at]).is_some_and(is_line_boundary);
    let mut end = points.len();
    if end > 0 && breaks_at(end - 1) {
        end -= if end > 1 && points[end - 2] == u32::from('\r') && points[end - 1] == u32::from('\n') { 2 } else { 1 };
    }
    let mut out = SurrogateTextBuilder::default();
    if !points.is_empty() {
        out.push_str("    ");
    }
    let mut at = 0;
    while at < end {
        if breaks_at(at) {
            if points[at] == u32::from('\r') && at + 1 < end && points[at + 1] == u32::from('\n') {
                at += 1;
            }
            out.push_str("\n    ");
        } else {
            out.push_code_point(points[at]);
        }
        at += 1;
    }
    out.finish()
}
