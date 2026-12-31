//! The scan report as a SARIF 2.1.0 log, for GitHub code scanning: one rule per signature found, one
//! result per finding, and an error-level result for each target that could not be scanned. The
//! evidence is fingerprinted, never quoted.

mod findings;

use saw_model::documents::scan::TargetResult;
use saw_model::scan_report::ScanReport;
use saw_model::signature_words::SignatureWords;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_escape::encoded;
use saw_utils::encodings::surrogate_text::{SurrogateText, SurrogateTextBuilder};
use saw_utils::json::writing::{Style, to_string};
use saw_utils::safe_text::plain;

use super::redaction::sha256_hex;
use super::safe::plain_text;

const SCHEMA: &str = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json";
const TOOL_NAME: &str = "saw";
const INFORMATION_URI: &str = "https://github.com/Ndevu12/stayAwakeBot";
const NOT_SCANNED_ID: &str = "saw-target-not-scanned";
const NOT_SCANNED_HELP: &str = "A target that could not be scanned is not clean. Scan it again.";
/// The most characters of a target or a reason a not-scanned message shows.
const NOT_SCANNED_LIMIT: usize = 200;

/// Write the SARIF log of a scan. Takes the report, the signatures' words and the release saw is.
/// Returns the text.
pub fn render_sarif(report: &ScanReport, words: &SignatureWords, release: &str) -> Result<String, String> {
    let document = report.to_document();
    let mut rule_ids: Vec<&str> = Vec::new();
    let mut rules = Vec::new();
    let mut results = Vec::new();
    for result in &document.results {
        for finding in result.findings.iter().chain(&result.weaknesses) {
            let index = match rule_ids.iter().position(|id| *id == finding.signature_id) {
                Some(index) => index,
                None => {
                    rule_ids.push(&finding.signature_id);
                    rules.push(findings::rule(finding, words));
                    rules.len() - 1
                }
            };
            results.push(findings::result(result, finding, index, words));
        }
    }
    let errored: Vec<&TargetResult> = document.results.iter().filter(|result| result.error.as_deref().is_some_and(|error| !error.is_empty())).collect();
    if !errored.is_empty() {
        rules.push(not_scanned_rule());
        results.extend(errored.iter().map(|result| not_scanned_result(result, rules.len() - 1)));
    }
    let unscanned: Vec<Value> = errored.iter().map(|result| entries(vec![("level", Value::plain_text("error")), ("message", entries(vec![("text", Value::plain_text(&not_scanned_text(result)))]))])).collect();
    let driver = entries(vec![("name", Value::plain_text(TOOL_NAME)), ("informationUri", Value::plain_text(INFORMATION_URI)), ("version", Value::plain_text(release)), ("rules", Value::list(rules))]);
    let invocation = entries(vec![("executionSuccessful", Value::Bool(unscanned.is_empty())), ("toolExecutionNotifications", Value::list(unscanned))]);
    let run = entries(vec![("tool", entries(vec![("driver", driver)])), ("invocations", Value::list(vec![invocation])), ("results", Value::list(results))]);
    let log = entries(vec![("$schema", Value::plain_text(SCHEMA)), ("version", Value::plain_text("2.1.0")), ("runs", Value::list(vec![run]))]);
    Ok(to_string(&log, Style::INDENTED).map_err(|error| error.to_string())? + "\n")
}

/// Build a JSON object. Takes its keys and values in order. Returns it.
fn entries(pairs: Vec<(&str, Value)>) -> Value {
    Value::map(pairs.into_iter().map(|(key, value)| (Value::plain_text(key), value)).collect())
}

/// The stable fingerprint of a finding's signature and place, so a triage decision carries across
/// runs. Takes the signature, the path and the line. Returns it.
fn location_fingerprint(signature_id: &str, path: &SurrogateText, line: Option<u64>) -> Value {
    let line = line.map(|line| line.to_string()).unwrap_or_default();
    let mut place = SurrogateTextBuilder::with_capacity(signature_id.len() + line.len() + 2);
    place.push_str(signature_id);
    place.push_char('|');
    place.push_view(path.view());
    place.push_char('|');
    place.push_str(&line);
    entries(vec![("sawSignatureLocation/v1", Value::plain_text(&sha256_hex(&place.finish())))])
}

fn not_scanned_rule() -> Value {
    entries(vec![
        ("id", Value::plain_text(NOT_SCANNED_ID)),
        ("name", Value::plain_text("TargetNotScanned")),
        ("shortDescription", entries(vec![("text", Value::plain_text("A target could not be scanned"))])),
        ("fullDescription", entries(vec![("text", Value::plain_text(NOT_SCANNED_HELP))])),
        ("help", entries(vec![("text", Value::plain_text(NOT_SCANNED_HELP))])),
        ("defaultConfiguration", entries(vec![("level", Value::plain_text("error"))])),
        ("properties", entries(vec![("category", Value::plain_text("scan")), ("tags", Value::list(vec![Value::plain_text("scan")]))])),
    ])
}

fn not_scanned_text(result: &TargetResult) -> String {
    let target = plain(&result.target, NOT_SCANNED_LIMIT);
    let reason = plain_text(result.error.as_deref().unwrap_or_default(), NOT_SCANNED_LIMIT);
    format!("{target} could not be scanned and is not clean. Reason: {reason}")
}

fn not_scanned_result(result: &TargetResult, rule_index: usize) -> Value {
    let target = if result.target.view().is_empty() { &SurrogateText::from(".") } else { &result.target };
    let location = entries(vec![("physicalLocation", entries(vec![("artifactLocation", entries(vec![("uri", Value::plain_text(&percent_encoded(target)))]))]))]);
    entries(vec![
        ("ruleId", Value::plain_text(NOT_SCANNED_ID)),
        ("ruleIndex", Value::Integer(rule_index as i64)),
        ("level", Value::plain_text("error")),
        ("message", entries(vec![("text", Value::plain_text(&not_scanned_text(result)))])),
        ("locations", Value::list(vec![location])),
        ("partialFingerprints", location_fingerprint(NOT_SCANNED_ID, target, None)),
        ("properties", entries(vec![("target", Value::text(result.target.clone())), ("source", Value::plain_text(&result.source))])),
    ])
}

/// Percent-encode a target's own bytes for a URI, all but letters, digits and `_.-~/:@`.
fn percent_encoded(target: &SurrogateText) -> String {
    encoded(target)
        .unwrap_or_else(|| target.with_surrogates_replaced().into_bytes())
        .into_iter()
        .map(|byte| if byte.is_ascii_alphanumeric() || b"_.-~/:@".contains(&byte) { char::from(byte).to_string() } else { format!("%{byte:02X}") })
        .collect()
}
