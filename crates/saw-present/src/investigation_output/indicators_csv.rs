//! Writes the indicators as CSV: kind, value, first seen, repositories and signatures.

use saw_model::documents::investigation::Investigation;
use saw_utils::csv::writing::record;

use super::words::indicator_kind_name;

/// The indicator CSV's header.
pub const INDICATOR_COLUMNS: [&str; 5] = ["kind", "value", "first_seen", "repositories", "signatures"];

/// Write the indicator CSV, its header first.
pub fn indicators_csv(investigation: &Investigation) -> String {
    let mut text = record(&INDICATOR_COLUMNS);
    for indicator in &investigation.indicators {
        text.push_str(&record(&[
            indicator_kind_name(indicator.kind),
            spreadsheet_safe(&indicator.value),
            indicator.first_seen.clone().unwrap_or_default(),
            spreadsheet_safe(&indicator.repositories.join(" ")),
            spreadsheet_safe(&indicator.signature_ids.join(" ")),
        ]));
    }
    text
}

/// Give a cell a spreadsheet reads as text, a leading `=`, `+`, `-`, `@`, tab or carriage return kept behind a `'`.
pub fn spreadsheet_safe(cell: &str) -> String {
    if cell.starts_with(['=', '+', '-', '@', '\t', '\r']) { format!("'{cell}") } else { cell.to_string() }
}
