//! Tests for the investigation's report folder: every report is written and parses, the HTML page is
//! inert, the STIX ids are stable, the redacted copy names no actor, and the incident reads plainly.

#[path = "../../saw-model/tests/support/investigation_fixture.rs"]
mod investigation_fixture;

use std::fs;
use std::path::Path;

use saw_model::documents::investigation::{Indicator, IndicatorKind, Investigation};
use saw_platform::sandbox::Isolated;
use saw_present::investigation_output::stix_ids::name_based_uuid;
use saw_present::investigation_output::{INDICATOR_COLUMNS, REDACTED_FOLDER, TIMELINE_COLUMNS, rendered_reports, write_report_folder};
use saw_utils::csv::rows;
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;

use investigation_fixture::{ACTORS, AUTHORS, ENTRY_COMMIT, investigation};

const REPORTS: [&str; 9] = ["investigation.json", "incident.md", "incident.html", "cleanup.md", "indicators.stix.json", "indicators.misp.json", "indicators.csv", "timeline.csv", "timeline.jsonl"];

fn report(name: &str) -> String {
    rendered_reports(&investigation()).unwrap().into_iter().find(|(file, _)| *file == name).unwrap().1
}

fn csv_rows(text: &str) -> Vec<Vec<String>> {
    rows(text).map(Result::unwrap).collect()
}

fn keys(value: &Value) -> Vec<String> {
    value.as_map().unwrap().iter().map(|(key, _)| key.as_text().unwrap().to_string()).collect()
}

fn texts_of(value: &Value) -> Vec<String> {
    value.as_list().unwrap().iter().map(|item| item.as_text().unwrap().to_string()).collect()
}

fn stix_indicator_ids(folder: &Path) -> Vec<String> {
    let bundle = loads(&fs::read_to_string(folder.join("indicators.stix.json")).unwrap()).unwrap();
    bundle.get("objects").unwrap().as_list().unwrap().iter().filter(|object| object.get("type").unwrap().as_text() == Some("indicator")).map(|object| object.get("id").unwrap().as_text().unwrap().to_string()).collect()
}

#[test]
fn every_report_and_its_redacted_copy_is_written_and_parses() {
    let isolated = Isolated::new("investigation-reports").unwrap();
    let folder = write_report_folder(&isolated.root().join("case"), &investigation()).unwrap();
    assert_eq!(folder, isolated.root().join("case").join("report"));
    for (place, rows) in [(folder.clone(), 8), (folder.join(REDACTED_FOLDER), 7)] {
        for name in REPORTS {
            let text = fs::read_to_string(place.join(name)).unwrap_or_else(|error| panic!("{name}: {error}"));
            if name.ends_with(".json") {
                loads(&text).unwrap_or_else(|error| panic!("{name}: {error}"));
            }
        }
        let indicators = csv_rows(&fs::read_to_string(place.join("indicators.csv")).unwrap());
        assert_eq!(indicators[0], INDICATOR_COLUMNS);
        assert_eq!(indicators.len(), rows);
        assert!(indicators.iter().all(|row| row.len() == INDICATOR_COLUMNS.len()));
        let timeline = csv_rows(&fs::read_to_string(place.join("timeline.csv")).unwrap());
        assert_eq!(timeline[0], TIMELINE_COLUMNS);
        assert!(timeline.len() == 6 && timeline.iter().all(|row| row.len() == TIMELINE_COLUMNS.len()));
        let lines = fs::read_to_string(place.join("timeline.jsonl")).unwrap();
        assert_eq!(lines.lines().count(), 5);
        for line in lines.lines() {
            assert_eq!(keys(&loads(line).unwrap())[..3], ["message", "datetime", "timestamp_desc"]);
        }
    }
    let kept: Investigation = serde_json::from_str(&fs::read_to_string(folder.join("investigation.json")).unwrap()).unwrap();
    assert_eq!(kept, investigation());
}

#[test]
fn a_csv_value_holding_a_comma_and_quotes_reads_back_whole_and_a_file_name_is_context_only() {
    let indicators = csv_rows(&report("indicators.csv"));
    assert!(indicators.iter().any(|row| row[0] == "file_name" && row[1] == "loader, \"v2\".js" && row[2] == "context"), "{indicators:?}");
    assert!(indicators.iter().skip(1).filter(|row| row[0] != "file_name").all(|row| row[2] == "detection"), "{indicators:?}");
    let misp = report("indicators.misp.json");
    let event = loads(&misp).unwrap();
    let attributes = event.get("Event").unwrap().get("Attribute").unwrap();
    let file_name = attributes.as_list().unwrap().iter().find(|attribute| attribute.get("type").unwrap().as_text() == Some("filename")).expect("a file name attribute");
    assert_eq!(file_name.get("to_ids"), Some(Value::Bool(false)));
}

#[test]
fn the_html_page_runs_no_script_loads_nothing_and_escapes_every_value() {
    let page = report("incident.html");
    assert!(page.contains("src/&lt;b&gt;bold&lt;/b&gt;.js"), "{page}");
    for refused in ["<script", "<b>", " src=", "href=", "<link", "@import", "url("] {
        assert!(!page.to_lowercase().contains(refused), "{refused} in the page");
    }
}

#[test]
fn the_stix_ids_are_the_same_in_every_run() {
    let isolated = Isolated::new("investigation-stix").unwrap();
    let first = write_report_folder(&isolated.root().join("first"), &investigation()).unwrap();
    let mut later = investigation();
    later.generated_at = "2027-01-05T18:30:00Z".to_string();
    let second = write_report_folder(&isolated.root().join("second"), &later).unwrap();
    let ids = stix_indicator_ids(&first);
    assert_eq!(ids.len(), 6);
    assert_eq!(ids, stix_indicator_ids(&second));
    let bundle = loads(&report("indicators.stix.json")).unwrap();
    let objects = bundle.get("objects").unwrap();
    let objects = objects.as_list().unwrap();
    assert!(objects.iter().all(|object| object.get("spec_version").unwrap().as_text() == Some("2.1")));
    let report_object = objects.iter().find(|object| object.get("type").unwrap().as_text() == Some("report")).unwrap();
    assert_eq!(texts_of(&report_object.get("object_refs").unwrap()), ids);
    let patterns: Vec<String> = objects.iter().filter_map(|object| object.get("pattern")).map(|pattern| pattern.as_text().unwrap().to_string()).collect();
    assert!(patterns.contains(&"[file:hashes.'SHA-256' = '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08']".to_string()), "{patterns:?}");
    assert!(!patterns.iter().any(|pattern| pattern.starts_with("[file:name")), "{patterns:?}");
}

#[test]
fn the_name_based_uuid_is_version_5() {
    let dns = [0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8];
    assert_eq!(name_based_uuid(&dns, b"python.org"), "886313e1-3b8a-5372-9b90-0c9aee199e5d");
}

#[test]
fn the_misp_event_uses_only_the_agreed_attribute_types() {
    let event = loads(&report("indicators.misp.json")).unwrap().get("Event").unwrap();
    assert_eq!(event.get("date").unwrap().as_text(), Some("2026-12-31"));
    assert!(event.get("info").unwrap().as_text().unwrap().contains("example-org"));
    let types: Vec<String> = event.get("Attribute").unwrap().as_list().unwrap().iter().map(|attribute| attribute.get("type").unwrap().as_text().unwrap().to_string()).collect();
    assert_eq!(types, ["sha256", "git-commit-id", "github-username", "url", "domain", "filename"]);
}

#[test]
fn the_redacted_copy_names_no_actor_login_and_no_commit_author() {
    let isolated = Isolated::new("investigation-redacted").unwrap();
    let folder = write_report_folder(&isolated.root().join("case"), &investigation()).unwrap().join(REDACTED_FOLDER);
    for name in REPORTS {
        let text = fs::read_to_string(folder.join(name)).unwrap().to_lowercase();
        for real in ACTORS.iter().chain(AUTHORS.iter()) {
            assert!(!text.contains(&real.to_lowercase()), "{real} in redacted {name}");
        }
    }
    let incident = fs::read_to_string(folder.join("incident.md")).unwrap();
    assert!(incident.contains("`account_1`") && incident.contains("`account_2/tools`") && !incident.contains("actor-"), "{incident}");
    let csv = fs::read_to_string(folder.join("indicators.csv")).unwrap();
    assert!(!csv.lines().any(|line| line.starts_with("actor,")), "{csv}");
    for name in ["indicators.stix.json", "indicators.misp.json"] {
        let text = fs::read_to_string(folder.join(name)).unwrap();
        assert!(!text.contains("github-username") && !text.contains("user-account"), "{name}: {text}");
    }
}

#[test]
fn the_incident_names_the_entry_and_every_repository_state_in_plain_words() {
    let incident = report("incident.md");
    assert!(incident.contains(&format!("The first bad change is commit `{}` on `refs/heads/main` in `example-org/web`, pushed by `dev-alpha`", &ENTRY_COMMIT[..12])), "{incident}");
    for (repository, state) in [
        ("example-org/web", "infected now: a branch or tag tip holds a payload"),
        ("example-org/api", "compromised history: infected content is in the past commits of a branch or tag, not at its tip"),
        ("dev-beta/tools", "residue only: infected content is held outside every branch and tag"),
        ("dev-beta/notes", "clean"),
    ] {
        assert!(incident.contains(&format!("| `{repository}` | {state} |")), "{repository} {state}\n{incident}");
    }
    let headings: Vec<&str> = incident.lines().filter(|line| line.starts_with("## ")).collect();
    assert_eq!(headings, ["## What happened", "## Entry", "## Spread", "## Now", "## At risk", "## Clean-up order", "## What only GitHub Support can do"]);
    assert!(!incident.to_lowercase().contains("rotate"));
    assert!(incident.contains("- `dev-beta/tools`: part of its history could not be checked: 3 stored versions could not be read."), "{incident}");
    assert!(incident.contains("- `example-org/api`: `vite.config.js` needs review: unconfirmed signs of infection (`oversized-config-line`)."), "{incident}");
    assert!(report("incident.html").contains("part of its history could not be checked"));
    let document = report("investigation.json");
    assert!(document.contains("\"unread_versions\": 3") && document.contains("\"review_blobs\""), "{document}");
}

#[test]
fn the_redacted_copy_names_no_investigated_account_owner_or_author_even_inside_a_path_or_a_reason() {
    let isolated = Isolated::new("investigation-redacted-owners").unwrap();
    let mut shared = investigation();
    shared.repositories[0].payload_blobs[0].paths.extend([format!("src/{}.js", ACTORS[0]), format!("src/{}.js", AUTHORS[1])]);
    shared.repositories[1].partly_read = Some(format!("its copy of {}/api could not be fully read", "example-org"));
    for named in [ACTORS[0], AUTHORS[1]] {
        shared.indicators.push(Indicator { kind: IndicatorKind::FileName, value: format!("{named}.js"), first_seen: None, repositories: vec!["example-org/web".into()], signature_ids: Vec::new() });
    }
    let folder = write_report_folder(&isolated.root().join("case"), &shared).unwrap().join(REDACTED_FOLDER);
    for (case, name) in REPORTS.iter().enumerate() {
        let text = fs::read_to_string(folder.join(name)).unwrap().to_lowercase();
        let named = |real: &&str| text.contains(&real.to_lowercase());
        assert!(!text.contains("example-org") && !ACTORS.iter().any(named) && !AUTHORS.iter().any(named), "case {case}");
    }
}

#[test]
fn an_author_named_like_a_ref_namespace_leaves_every_ref_of_the_redacted_copy_its_kind() {
    let isolated = Isolated::new("investigation-redacted-ref-kinds").unwrap();
    let mut shared = investigation();
    for (case, author) in ["heads", "pull", "head"].into_iter().enumerate() {
        shared.repositories[0].carrying_commits[0].author = author.to_string();
        let folder = write_report_folder(&isolated.root().join(format!("case-{case}")), &shared).unwrap().join(REDACTED_FOLDER);
        let text = fs::read_to_string(folder.join("investigation.json")).unwrap();
        assert!(text.contains("refs/heads/main") && text.contains("refs/pull/7/head") && !text.contains("refs/author_"), "case {case}");
    }
}

#[test]
fn a_stix_object_keeps_its_created_time_from_run_to_run_and_every_time_has_milliseconds() {
    let bundle_of = |generated_at: &str| {
        let mut run = investigation();
        run.generated_at = generated_at.to_string();
        let rendered = rendered_reports(&run).unwrap().into_iter().find(|(file, _)| *file == "indicators.stix.json").unwrap().1;
        loads(&rendered).unwrap()
    };
    let created_of = |bundle: &Value| -> Vec<(String, String)> {
        let objects = bundle.get("objects").unwrap();
        objects.as_list().unwrap().iter().map(|object| (object.get("id").unwrap().as_text().unwrap().to_string(), object.get("created").unwrap().as_text().unwrap().to_string())).collect()
    };
    let (first, later) = (bundle_of("2026-12-31T09:00:00+00:00"), bundle_of("2027-01-05T18:30:00.25+00:00"));
    let later_created: std::collections::BTreeMap<String, String> = created_of(&later).into_iter().collect();
    for (case, (id, created)) in created_of(&first).into_iter().enumerate() {
        assert!(later_created.get(&id).is_none_or(|again| *again == created), "case {case}");
    }
    let millisecond_utc = |time: &str| time.len() == 24 && time.ends_with('Z') && time.as_bytes()[19] == b'.';
    for (case, bundle) in [first, later].iter().enumerate() {
        for object in bundle.get("objects").unwrap().as_list().unwrap().iter() {
            for field in ["created", "modified", "valid_from", "published"] {
                assert!(object.get(field).is_none_or(|time| millisecond_utc(time.as_text().unwrap())), "case {case}");
            }
        }
    }
}

#[test]
fn a_misp_attribute_id_belongs_to_its_event() {
    let uuids_of = |generated_at: &str| -> Vec<String> {
        let mut run = investigation();
        run.generated_at = generated_at.to_string();
        let rendered = rendered_reports(&run).unwrap().into_iter().find(|(file, _)| *file == "indicators.misp.json").unwrap().1;
        let event = loads(&rendered).unwrap().get("Event").unwrap();
        event.get("Attribute").unwrap().as_list().unwrap().iter().map(|attribute| attribute.get("uuid").unwrap().as_text().unwrap().to_string()).collect()
    };
    let (first, again, later) = (uuids_of("2026-12-31T09:00:00Z"), uuids_of("2026-12-31T09:00:00Z"), uuids_of("2027-01-05T18:30:00Z"));
    assert_eq!(first, again, "case 1");
    assert!(first.iter().all(|uuid| !later.contains(uuid)), "case 2");
}
