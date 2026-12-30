//! The terminal's section on the weaknesses found: ways in to close, which do not affect the verdict.

use saw_model::documents::scan::TargetResult;
use saw_model::signature_words::SignatureWords;
use saw_ui::icons::INFO;
use saw_utils::safe_text::plain;

use super::TerminalLayout;
use crate::scan_output::location::location;
use crate::scan_output::safe::FIELD_LIMIT;
use crate::scan_output::words::what_it_is;

/// Write the weaknesses of each target that has any, or a pointer to the full report without detail.
pub fn weaknesses(ordered: &[&TargetResult], words: &SignatureWords, layout: TerminalLayout) -> Vec<String> {
    let weak: Vec<&TargetResult> = ordered.iter().copied().filter(|result| !result.weaknesses.is_empty()).collect();
    if weak.is_empty() {
        return Vec::new();
    }
    let total: usize = weak.iter().map(|result| result.weaknesses.len()).sum();
    let mut out = vec![String::new(), format!("Weaknesses ({total}) — ways in to close by hand; they do not affect the verdict")];
    if !layout.detail {
        out.push("Each one is in the full report (path below).".to_string());
        return out;
    }
    for result in weak {
        out.extend([String::new(), format!("  {}", plain(&result.target, FIELD_LIMIT))]);
        for weakness in &result.weaknesses {
            let what = what_it_is(words, &weakness.signature_id, &weakness.category);
            out.push(format!("    {INFO} [{}]  {what}  —  {}", weakness.severity.name(), location(weakness, plain)));
        }
    }
    out
}

/// Count the weaknesses of every target.
pub fn count(results: &[TargetResult]) -> usize {
    results.iter().map(|result| result.weaknesses.len()).sum()
}
