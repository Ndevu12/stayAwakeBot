//! Writes the indicators as CSV: kind, value, whether it serves detection or context, first seen,
//! repositories and signatures.

use saw_model::documents::investigation::Investigation;
use saw_utils::csv::writing::record;

use super::words::indicator_kind_name;

/// The indicator CSV's header.
pub const INDICATOR_COLUMNS: [&str; 6] = ["kind", "value", "use", "first_seen", "repositories", "signatures"];

/// Write the indicator CSV, its header first.
pub fn indicators_csv(investigation: &Investigation) -> String {
    let mut text = record(&INDICATOR_COLUMNS);
    for indicator in &investigation.indicators {
        text.push_str(&record(&[
            indicator_kind_name(indicator.kind),
            indicator.value.clone(),
            if indicator.kind.context_only() { "context" } else { "detection" }.to_string(),
            indicator.first_seen.clone().unwrap_or_default(),
            indicator.repositories.join(" "),
            indicator.signature_ids.join(" "),
        ]));
    }
    text
}
