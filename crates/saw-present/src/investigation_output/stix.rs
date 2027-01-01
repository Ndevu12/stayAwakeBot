//! Writes the indicators into a STIX 2.1 bundle: saw's identity, one indicator per value that marks
//! compromise and a report naming them.

use saw_model::documents::investigation::{Indicator, IndicatorKind, Investigation};
use saw_utils::data_value::Value;
use saw_utils::local_time::{Now, iso_text};
use saw_utils::rfc3339::utc_microseconds;

use super::incident::incident_title;
use super::json_values::{indented, object, text, texts};
use super::stix_ids::stix_id;
use super::words::{indicator_kind_name, indicator_kind_words};

/// When every object whose id stays the same from run to run was created, in STIX's form.
const STABLE_OBJECTS_CREATED: &str = "2026-12-31T00:00:00.000Z";

/// Write the STIX 2.1 bundle of an investigation's indicators.
pub fn stix_bundle(investigation: &Investigation) -> Result<String, String> {
    let created = stix_time(&investigation.generated_at);
    let modified = created.clone().max(STABLE_OBJECTS_CREATED.to_string());
    let identity = stix_id("identity", "saw");
    let run_name = format!("{}|{}", investigation.generated_at, investigation.accounts.join(","));
    let mut objects = vec![object(vec![
        ("type", text("identity")),
        ("spec_version", text("2.1")),
        ("id", text(&identity)),
        ("created", text(STABLE_OBJECTS_CREATED)),
        ("modified", text(&modified)),
        ("name", text("saw")),
        ("identity_class", text("system")),
    ])];
    let mut referenced = Vec::new();
    for indicator in investigation.indicators.iter().filter(|indicator| !indicator.kind.context_only()) {
        let id = stix_id("indicator", &format!("{}:{}", indicator_kind_name(indicator.kind), indicator.value));
        objects.push(indicator_object(indicator, &id, &identity, &modified));
        referenced.push(id);
    }
    if referenced.is_empty() {
        referenced.push(identity.clone());
    }
    objects.push(object(vec![
        ("type", text("report")),
        ("spec_version", text("2.1")),
        ("id", text(&stix_id("report", &run_name))),
        ("created_by_ref", text(&identity)),
        ("created", text(&created)),
        ("modified", text(&created)),
        ("name", text(&incident_title(investigation))),
        ("report_types", texts(&["threat-report"])),
        ("published", text(&created)),
        ("object_refs", texts(&referenced)),
    ]));
    let bundle = object(vec![("type", text("bundle")), ("id", text(&stix_id("bundle", &run_name))), ("objects", Value::list(objects))]);
    indented(&bundle)
}

fn indicator_object(indicator: &Indicator, id: &str, identity: &str, modified: &str) -> Value {
    let kind_type = if indicator.kind == IndicatorKind::Actor { "compromised" } else { "malicious-activity" };
    let valid_from = indicator.first_seen.as_deref().map_or_else(|| modified.to_string(), stix_time);
    object(vec![
        ("type", text("indicator")),
        ("spec_version", text("2.1")),
        ("id", text(id)),
        ("created_by_ref", text(identity)),
        ("created", text(STABLE_OBJECTS_CREATED)),
        ("modified", text(modified)),
        ("name", text(&format!("{}: {}", indicator_kind_words(indicator.kind), indicator.value))),
        ("indicator_types", texts(&[kind_type])),
        ("pattern", text(&stix_pattern(indicator))),
        ("pattern_type", text("stix")),
        ("valid_from", text(&valid_from)),
        ("x_saw_repositories", texts(&indicator.repositories)),
        ("x_saw_signature_ids", texts(&indicator.signature_ids)),
    ])
}

/// Give the STIX pattern that matches an indicator's value.
pub fn stix_pattern(indicator: &Indicator) -> String {
    let literal = format!("'{}'", indicator.value.replace('\\', "\\\\").replace('\'', "\\'"));
    match indicator.kind {
        IndicatorKind::FileSha256 => format!("[file:hashes.'SHA-256' = {literal}]"),
        IndicatorKind::GitBlob => format!("[file:x_git_blob_id = {literal}]"),
        IndicatorKind::Commit => format!("[x-git-commit:commit_id = {literal}]"),
        IndicatorKind::Actor => format!("[user-account:account_type = 'github' AND user-account:account_login = {literal}]"),
        IndicatorKind::Url => format!("[url:value = {literal}]"),
        IndicatorKind::Domain => format!("[domain-name:value = {literal}]"),
        IndicatorKind::FileName => format!("[file:name = {literal}]"),
    }
}

/// Give an RFC 3339 time in the UTC form STIX takes, to the millisecond, or the time as given.
fn stix_time(time: &str) -> String {
    let Some(at) = utc_microseconds(time) else { return time.to_string() };
    let whole = iso_text(&Now { utc_microseconds: at - at.rem_euclid(1_000_000), local_offset_seconds: 0 });
    format!("{}.{:03}Z", whole.trim_end_matches("+00:00"), at.rem_euclid(1_000_000) / 1_000)
}
