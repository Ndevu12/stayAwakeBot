//! The ruled block on standard error that points at a written report, as main's
//! `_print_report_pointer` writes it.

use std::path::Path;

use saw_ui::{LINE, rule};

use super::files::LATEST_JSON;
use super::link::path_link;

/// How wide the block's rules are.
const RULE_WIDTH: usize = 72;

/// Write the block pointing at a written report. Takes the report's Markdown file, whether the
/// terminal left its detail to it, why, and whether colour is on. Returns the block's lines.
pub fn report_pointer(report_path: &Path, spilled: bool, reason: &str, on: bool) -> String {
    let head = match (spilled, reason.is_empty()) {
        (false, _) => "A copy of this report is saved:".to_string(),
        (true, true) => "The full report, with everything this scan found:".to_string(),
        (true, false) => format!("The full report, with everything this scan found in {reason}:"),
    };
    let tip = if on { "  (click a path to open it)" } else { "" };
    let bar = rule(RULE_WIDTH, LINE);
    [
        bar.clone(),
        format!("{head}{tip}"),
        format!("  \u{2192} {}", path_link(report_path, on)),
        format!("    for tools: {}", path_link(&report_path.with_file_name(LATEST_JSON), on)),
        bar,
    ]
    .join("\n")
}
