//! The scan report as `saw scan --json` prints it, and as the `-d` bundle's `latest.json` keeps it.

use saw_model::scan_report::ScanReport;
use saw_model::signature_words::SignatureWords;
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;
use saw_utils::json::writing::{Style, to_string};

use super::redaction::fingerprint;
use super::words::described;

/// Write the scan document for standard output, every finding and advisory described in its own
/// words and its evidence whole. Takes the report and the signatures' words. Returns the text.
pub fn render_json(report: &ScanReport, words: &SignatureWords) -> Result<String, String> {
    let mut document = report.to_document();
    for result in &mut document.results {
        for item in result.every_finding_mut() {
            item.description = described(words, &item.signature_id, &item.category, &item.description).to_string();
        }
    }
    Ok(to_string(&document, Style::INDENTED).map_err(|error| error.to_string())? + "\n")
}

/// Write the scan document a kept report holds: the evidence of each finding, accepted or not, and advisory
/// fingerprinted, never quoted. Takes the report. Returns the text.
pub fn render_kept_json(report: &ScanReport) -> Result<String, String> {
    let written = to_string(&report.to_document(), Style::LINE).map_err(|error| error.to_string())?;
    let document = loads(&written).map_err(|error| error.to_string())?;
    let kept = entries_changed(&document, &|key, value| match key {
        "results" => items_changed(value, &|result| entries_changed(result, &|key, value| match key {
            "findings" | "advisories" | "accepted" | "weaknesses" => items_changed(value, &|item| entries_changed(item, &|key, value| if key == "evidence" { fingerprinted(value) } else { value.clone() })),
            _ => value.clone(),
        })),
        _ => value.clone(),
    });
    Ok(to_string(&kept, Style::INDENTED).map_err(|error| error.to_string())? + "\n")
}

/// Fingerprint one piece of evidence: null stays null, and empty evidence is written as null.
fn fingerprinted(evidence: &Value) -> Value {
    let text = match evidence {
        Value::Text(text) => text.as_str().into(),
        Value::TextWithSurrogates(points) => saw_utils::encodings::surrogate_text::SurrogateText::from_code_points(points.to_vec()),
        _ => return evidence.clone(),
    };
    if text.view().is_empty() { Value::Null } else { fingerprint(&text).value() }
}

fn entries_changed(value: &Value, change: &dyn Fn(&str, &Value) -> Value) -> Value {
    let Value::Map(entries) = value else { return value.clone() };
    Value::map(
        entries
            .iter()
            .map(|(key, item)| {
                let changed = match &key {
                    Value::Text(name) => change(name, &item),
                    _ => item.clone(),
                };
                (key, changed)
            })
            .collect(),
    )
}

fn items_changed(value: &Value, change: &dyn Fn(&Value) -> Value) -> Value {
    let Value::List(items) = value else { return value.clone() };
    Value::list(items.iter().map(|item| change(&item)).collect())
}
