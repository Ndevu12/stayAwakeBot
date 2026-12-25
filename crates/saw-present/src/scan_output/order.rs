//! The order every writer lists targets in, and the label each target's standing is shown with.

use std::cmp::Reverse;

use saw_model::documents::scan::TargetResult;
use saw_model::scan_report::Standing;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// Order targets worst first: by standing, then most findings, then name. Takes the targets.
/// Returns them in that order.
pub fn report_order(results: &[TargetResult]) -> Vec<&TargetResult> {
    let mut ordered: Vec<&TargetResult> = results.iter().collect();
    ordered.sort_by(|a, b| key(a).cmp(&key(b)));
    ordered
}

fn key(result: &TargetResult) -> (Standing, Reverse<u64>, &SurrogateText) {
    (result.standing(), Reverse(result.summary.total), &result.target)
}

/// Name a target's standing as the terminal shows it. Takes the target. Returns the label.
pub fn label(result: &TargetResult) -> &'static str {
    match result.standing() {
        Standing::Infected => "INFECTED",
        Standing::Suspicious => "SUSPECT",
        Standing::Unread => "ERROR",
        Standing::Residue => "RESIDUE",
        Standing::Clean => "clean",
    }
}
