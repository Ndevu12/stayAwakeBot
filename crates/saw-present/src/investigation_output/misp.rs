//! Writes the indicators into a MISP event, one attribute per value MISP has a type for.

use saw_model::documents::investigation::{Indicator, IndicatorKind, Investigation};
use saw_utils::data_value::Value;

use super::incident::incident_title;
use super::json_values::{indented, object, text};
use super::stix_ids::saw_uuid;
use super::words::indicator_kind_words;

/// Write the MISP event of an investigation's indicators.
pub fn misp_event(investigation: &Investigation) -> Result<String, String> {
    let run_name = format!("misp-event|{}|{}", investigation.generated_at, investigation.accounts.join(","));
    let event_uuid = saw_uuid(&run_name);
    let attributes: Vec<Value> = investigation.indicators.iter().filter_map(|indicator| attribute(indicator, &event_uuid)).collect();
    let event = object(vec![
        ("uuid", text(&event_uuid)),
        ("info", text(&incident_title(investigation))),
        ("date", text(investigation.generated_at.get(..10).unwrap_or(&investigation.generated_at))),
        ("threat_level_id", text("1")),
        ("analysis", text("2")),
        ("distribution", text("0")),
        ("published", Value::Bool(false)),
        ("Attribute", Value::list(attributes)),
    ]);
    indented(&object(vec![("Event", event)]))
}

/// Give the MISP type, category and detection flag of an indicator kind, none when MISP has no type for it.
pub fn misp_type(kind: IndicatorKind) -> Option<(&'static str, &'static str, bool)> {
    match kind {
        IndicatorKind::FileSha256 => Some(("sha256", "Payload delivery", true)),
        IndicatorKind::FileName => Some(("filename", "Payload delivery", false)),
        IndicatorKind::Actor => Some(("github-username", "Social network", false)),
        IndicatorKind::Commit => Some(("git-commit-id", "Internal reference", false)),
        IndicatorKind::Url => Some(("url", "Network activity", true)),
        IndicatorKind::Domain => Some(("domain", "Network activity", true)),
        IndicatorKind::GitBlob => None,
    }
}

fn attribute(indicator: &Indicator, event_uuid: &str) -> Option<Value> {
    let (misp_kind, category, to_ids) = misp_type(indicator.kind)?;
    let mut comment = format!("{}. Seen in {}.", indicator_kind_words(indicator.kind), indicator.repositories.join(", "));
    if !indicator.signature_ids.is_empty() {
        comment.push_str(&format!(" Signatures: {}.", indicator.signature_ids.join(", ")));
    }
    let mut fields = vec![
        ("uuid", text(&saw_uuid(&format!("misp-attribute|{event_uuid}|{misp_kind}|{}", indicator.value)))),
        ("type", text(misp_kind)),
        ("category", text(category)),
        ("value", text(&indicator.value)),
        ("to_ids", Value::Bool(to_ids && !indicator.kind.context_only())),
        ("comment", text(&comment)),
    ];
    if let Some(first_seen) = &indicator.first_seen {
        fields.push(("first_seen", text(first_seen)));
    }
    Some(object(fields))
}
