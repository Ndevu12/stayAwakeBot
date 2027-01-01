//! Tests for the investigation document: it reads back as written, its names are snake_case, and it
//! refuses a field it does not know.

#[path = "support/investigation_fixture.rs"]
mod investigation_fixture;

use saw_model::documents::investigation::Investigation;
use saw_utils::json::writing::{Style, to_string};

#[test]
fn the_investigation_document_reads_back_as_written() {
    let investigation = investigation_fixture::investigation();
    let written = to_string(&investigation, Style::INDENTED).unwrap();
    let read: Investigation = serde_json::from_str(&written).unwrap();
    assert_eq!(read, investigation);
}

#[test]
fn states_effects_and_kinds_are_written_in_snake_case() {
    let written = to_string(&investigation_fixture::investigation(), Style::LINE).unwrap();
    for name in [r#""infected_now""#, r#""compromised_history""#, r#""residue_only""#, r#""re_pushed""#, r#""removed_from_tip""#, r#""new_payload""#, r#""file_sha256""#, r#""git_blob""#, r#""file_name""#] {
        assert!(written.contains(name), "{name} missing from {written}");
    }
}

#[test]
fn a_field_the_document_does_not_know_is_refused() {
    let written = to_string(&investigation_fixture::investigation(), Style::LINE).unwrap();
    let widened = written.replacen(r#""saw_version""#, r#""unexpected": 1, "saw_version""#, 1);
    assert!(serde_json::from_str::<Investigation>(&widened).is_err());
    let nested = written.replacen(r#""forged_merge""#, r#""unexpected": 1, "forged_merge""#, 1);
    assert!(serde_json::from_str::<Investigation>(&nested).is_err());
}
