//! Writes the block a scan prints after its report: the flagged dependencies and the commands that
//! remove them, as main's `_print_dependency_actions` writes it.

use saw_model::scan_report::ScanResult;
use saw_model::scan_report::dependency_actions::{WHAT_THEY_CHANGE_PLAIN, dependency_actions, plain_lines};
use saw_ui::{LINE, rule};

/// The most packages listed under each heading.
const SHOWN_PER_HEADING: usize = 10;

/// Write the dependency actions of a scan. Takes each target's result. Returns the block, or None
/// when no finding or advisory names a package.
pub fn dependency_block(results: &[ScanResult]) -> Option<String> {
    let actions = dependency_actions(results.iter().flat_map(|result| result.findings.iter().chain(&result.advisories)));
    if actions.is_empty() {
        return None;
    }
    let bar = rule(72, LINE);
    let mut lines = vec![bar.clone(), "Compromised dependencies \u{2014} saw does not change your manifests for you:".to_string()];
    for (title, group) in [
        ("known-malicious \u{2014} remove and replace these", &actions.malicious),
        ("affected by an advisory \u{2014} move off these", &actions.vulnerable),
    ] {
        if !group.is_empty() {
            lines.push(String::new());
            lines.push(format!("  # {title}"));
            lines.extend(plain_lines(group, SHOWN_PER_HEADING));
        }
    }
    lines.push(String::new());
    lines.push(WHAT_THEY_CHANGE_PLAIN.to_string());
    lines.push(bar);
    Some(lines.join("\n"))
}
