//! Answer questions about the host judge's shared types, given as JSON lines. Used to compare with
//! `main`.

use std::io::{self, BufRead};

use saw_domains::host::document::{as_a_sentence, as_document, finding_groups, rotation_sentence, scope_notes, shown};
use saw_domains::host::models::{self, HygieneIssue};
use saw_domains::host::outcome::{blocked_issue, run_probe, CheckOutcome, CheckState, CheckStopped};
use saw_domains::host::live_processes::{check_live_processes, fingerprint, LiveCode, LiveCodeFindings};
use saw_platform::processes::{self, Process, Snapshot};
use saw_utils::json::writing::{to_string, Style};
use saw_utils::encodings::surrogate_text::SurrogateText;
use serde::Serialize;
use serde_json::{json, Value};

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_string()
}

fn optional_text(value: &Value) -> Option<String> {
    value.as_str().map(str::to_string)
}

/// Read a text that may hold lone surrogates: a JSON string, or `{"points": [...]}` for text the
/// JSON reader cannot hold.
fn surrogate_text(value: &Value) -> SurrogateText {
    match value["points"].as_array() {
        Some(points) => SurrogateText::from_code_points(points.iter().filter_map(|point| point.as_u64()).map(|point| point as u32).collect()),
        None => SurrogateText::from(text(value)),
    }
}

fn optional_surrogate_text(value: &Value) -> Option<SurrogateText> {
    (!value.is_null()).then(|| surrogate_text(value))
}

/// Write a value in main's `json.dumps` layout. Takes the value. Returns a JSON string holding the text.
fn written(value: &impl Serialize) -> Value {
    Value::String(to_string(value, Style::LINE).expect("the value is JSON"))
}

fn issue_from(value: &Value) -> HygieneIssue {
    HygieneIssue {
        id: text(&value["id"]),
        severity: text(&value["severity"]),
        title: surrogate_text(&value["title"]),
        detail: surrogate_text(&value["detail"]),
        remediation: surrogate_text(&value["remediation"]),
        command: optional_surrogate_text(&value["command"]),
        reference: optional_surrogate_text(&value["reference"]),
    }
}

fn issues_from(value: &Value) -> Vec<HygieneIssue> {
    value.as_array().map(|items| items.iter().map(issue_from).collect()).unwrap_or_default()
}

fn ids_from(value: &Value) -> Vec<String> {
    value.as_array().map(|items| items.iter().map(text).collect()).unwrap_or_default()
}

fn state_from(name: &str) -> CheckState {
    match name {
        "checked-clean" => CheckState::CheckedClean,
        "found" => CheckState::Found,
        "unknown" => CheckState::Unknown,
        "blocked" => CheckState::Blocked,
        _ => CheckState::NotImplemented,
    }
}

fn stopped_from(value: &Value) -> CheckStopped {
    CheckStopped { kind: text(&value[0]), message: text(&value[1]) }
}

fn outcome_json(outcome: &CheckOutcome) -> Value {
    written(&(&outcome.label, outcome.state.name(), &outcome.issues, &outcome.reason, outcome.established()))
}

fn snapshot_from(value: &Value) -> Snapshot {
    let processes = value["processes"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|item| Process {
                    pid: item["pid"].as_u64().unwrap_or_default() as u32,
                    argv: ids_from(&item["argv"]),
                    argv_unreadable: false,
                    identity: None,
                })
                .collect()
        })
        .unwrap_or_default();
    Snapshot {
        processes,
        unreadable: value["unreadable"].as_u64().unwrap_or_default() as usize,
        supported: value["supported"].as_bool().unwrap_or(true),
    }
}

fn answer(request: &Value) -> Value {
    let ids = ids_from(&request["ids"]);
    let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    let severity = text(&request["severity"]);
    match request["ask"].as_str().unwrap_or_default() {
        "issue" => written(&issue_from(&request["issue"])),
        "sequencing" => json!({
            "tier": models::incident_tier(&id_refs).map(models::IncidentTier::name),
            "rotation": models::rotation_safety(&id_refs).name(),
            "order": id_refs.iter().map(|id| models::response_order(id)).collect::<Vec<_>>(),
            "ranks": id_refs.iter().map(|id| models::display_rank(id, &severity).to_string()).collect::<Vec<_>>(),
            "triggers": id_refs.iter().map(|id| models::is_incident_trigger(id)).collect::<Vec<_>>(),
            "unsafe": id_refs.iter().map(|id| models::is_rotation_unsafe(id)).collect::<Vec<_>>(),
        }),
        "guidance" => json!([
            models::incident_response_sequence(),
            models::unconfirmed_staging_note(false),
            models::unconfirmed_staging_note(true),
            models::left_outside_a_control_note(false),
            models::left_outside_a_control_note(true),
            models::credential_exposure_note(),
        ]),
        "could_not_read" => {
            let paths: Vec<SurrogateText> = request["paths"].as_array().map(|items| items.iter().map(surrogate_text).collect()).unwrap_or_default();
            written(&models::could_not_read(&paths))
        }
        "blocked_issue" => written(&blocked_issue(&text(&request["label"]), surrogate_text(&request["reason"]), request["certifies"] == true)),
        "run_probe" => {
            let check = &request["check"];
            let predicate = &request["predicate"];
            let asked = || match predicate.get("raises") {
                Some(raised) => Err(stopped_from(raised)),
                None => Ok(optional_text(&predicate["returns"])),
            };
            let outcome = run_probe(
                &text(&request["label"]),
                || match check.get("raises") {
                    Some(raised) => Err(stopped_from(raised)),
                    None => Ok(issues_from(&check["issues"])),
                },
                if predicate.is_null() { None } else { Some(&asked) },
                request["certifies"] == true,
            );
            outcome_json(&outcome)
        }
        "live_processes" => {
            let snapshot = snapshot_from(&request["snapshot"]);
            let holding: Vec<LiveCode> = request["holding"]
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .map(|item| LiveCode {
                            process: snapshot.processes[item["at"].as_u64().unwrap_or_default() as usize].clone(),
                            code: text(&item["code"]),
                            reason: text(&item["reason"]),
                            confirmed: false,
                            short_name: None,
                        })
                        .collect()
                })
                .unwrap_or_default();
            written(&(check_live_processes(&snapshot, |_| Ok(LiveCodeFindings { found: holding, not_graded: Vec::new() })).unwrap_or_default(), snapshot.scope_note(), fingerprint(&text(&request["code"]))))
        }
        "running_process" => {
            let snapshot = processes::snapshot();
            let pid = request["pid"].as_u64().unwrap_or_default() as u32;
            let Some(found) = snapshot.processes.iter().find(|listed| listed.pid == pid).cloned() else {
                return Value::Null;
            };
            let live = LiveCode { code: found.argv.last().cloned().unwrap_or_default(), reason: "r".to_string(), process: found.clone(), confirmed: false, short_name: None };
            let fingerprints: Vec<String> = found.argv.iter().map(|arg| fingerprint(arg)).collect();
            written(&(&found.argv, fingerprints, check_live_processes(&snapshot, |_| Ok(LiveCodeFindings { found: vec![live], not_graded: Vec::new() })).unwrap_or_default()))
        }
        "document" => {
            let outcomes: Vec<CheckOutcome> = request["outcomes"]
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .map(|item| CheckOutcome {
                            label: text(&item["label"]),
                            state: state_from(&text(&item["state"])),
                            issues: issues_from(&item["issues"]),
                            reason: optional_text(&item["reason"]),
                        })
                        .collect()
                })
                .unwrap_or_default();
            let note = text(&request["processes_note"]);
            let issues: Vec<HygieneIssue> = outcomes.iter().flat_map(|outcome| outcome.issues.clone()).collect();
            let groups = finding_groups(&issues);
            json!({
                "document": to_string(&as_document(&outcomes, &[as_a_sentence(&note)]), Style::INDENTED).expect("the document is JSON"),
                "sentence": rotation_sentence(&issues),
                "groups": written(&(groups.critical, groups.warning, groups.review)),
                "scope_notes": scope_notes(&issues, &[as_a_sentence(&note)]),
            })
        }
        "shown" => json!(shown(&surrogate_text(&request["text"]))),
        other => json!({ "unknown_question": other }),
    }
}

fn main() {
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let line = line.expect("a request line");
        let request: Value = serde_json::from_str(&line).expect("a JSON request");
        println!("{}", serde_json::to_string(&answer(&request)).expect("an answer"));
    }
}
