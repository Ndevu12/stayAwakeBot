//! Answers JSON requests, one per line: runs a pass over the editor or agent controls under a
//! request's environment, makes one settings edit or writes report lines, and prints the answer.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};

use serde_json::{Value as Json, json};

use saw_act::agent_approvals::{self, edits};
use saw_act::editor_controls::{give_back, put_in_place, take_back};
use saw_cli::commands::harden::agent_rules::AgentCheck;
use saw_cli::commands::harden::editor_rules::EditorCheck;
use saw_model::agent_approvals::{AgentOutcome, AgentState, AgentsCorrected, AgentsTakenBack};
use saw_model::editor_controls::{EditorsCorrected, EditorsTakenBack};
use saw_present::harden::{agents_settled_lines, agents_taken_back_line};
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;
use saw_platform::env::Environment;
use saw_platform::files::path_text;
use saw_platform::os_text::os_string_of_text;
use saw_utils::encodings::surrogate_escape::decoded;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::value_writing::dumps;
use saw_platform::sandbox::stores::Stores;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::value_writing::dumps;
use saw_utils::jsonc::editing::{set_member, set_value, value_at, Edit};

fn text<'r>(request: &'r Json, field: &str) -> &'r str {
    request[field].as_str().unwrap_or_default()
}

fn corrected(done: &EditorsCorrected) -> Json {
    let outcomes: Vec<Json> =
        done.outcomes.iter().map(|outcome| json!([outcome.name, outcome.path.to_string_lossy(), outcome.state.name(), outcome.detail])).collect();
    json!({"outcomes": outcomes, "settled": done.settled(), "changed": done.changed()})
}

fn taken_back(back: &EditorsTakenBack) -> Json {
    let literals = |labels: &[SurrogateText]| labels.iter().map(|label| dumps(&Value::text(label.clone())).unwrap_or_default()).collect::<Vec<_>>();
    json!({"restored": literals(&back.restored), "kept": literals(&back.kept), "failed": literals(&back.failed), "unreadable_record": back.unreadable_record,
           "record_not_updated": back.record_not_updated, "done": back.done()})
}

fn edited(result: Option<(String, Edit)>) -> Json {
    result.map_or(Json::Null, |(text, edit)| json!([text, edit.key, edit.value, edit.was]))
}

fn edit(request: &Json) -> Json {
    let (body, key) = (text(request, "text"), text(request, "key"));
    let answer = match text(request, "op") {
        "value_at" => value_at(body, key).map(|found| json!(found)),
        "set_value" => set_value(body, key, text(request, "value")).map(edited),
        _ => set_member(body, key, text(request, "member"), text(request, "value")).map(edited),
    };
    answer.unwrap_or_else(|error| json!({"stopped": error.to_string()}))
}

/// Write a path's text as `json.dumps` writes it, each lone surrogate escaped.
fn path_literal(text: &SurrogateText) -> String {
    dumps(&Value::text(text.clone())).unwrap_or_default()
}

fn agents_corrected(done: &AgentsCorrected) -> Json {
    let outcomes: Vec<Json> = done
        .outcomes
        .iter()
        .map(|outcome| json!([outcome.name, path_literal(&path_text(&outcome.path)), outcome.state.name(), outcome.detail]))
        .collect();
    json!({"outcomes": outcomes, "settled": done.settled(), "changed": done.changed()})
}

fn agents_back(back: &AgentsTakenBack) -> Json {
    let literals = |paths: &[SurrogateText]| paths.iter().map(path_literal).collect::<Vec<_>>();
    json!({"restored": literals(&back.restored), "failed": literals(&back.failed), "unreadable_record": back.unreadable_record,
           "record_not_updated": back.record_not_updated, "done": back.done()})
}

fn agent_edit(request: &Json) -> Json {
    let (body, key) = (text(request, "text"), text(request, "key"));
    let answer = match text(request, "op") {
        "without" => edits::without(body, text(request, "rule")),
        "set_scalar" => edits::set_scalar(body, key, text(request, "literal")),
        "was_scalar" => edits::was_scalar(body, key),
        _ => {
            let rules: Vec<Value> = loads(&request["rules"].to_string()).ok().and_then(|rules| rules.as_list().map(|items| items.iter().collect())).unwrap_or_default();
            edits::put_rules_back(body, &rules)
        }
    };
    answer.map_or_else(|error| json!({"stopped": error.to_string()}), |found| json!(found))
}

fn agent_lines(request: &Json) -> Json {
    let state = |name: &str| match name {
        "withdrawn" => AgentState::Withdrawn,
        "already-safe" => AgentState::AlreadySafe,
        _ => AgentState::NotWritten,
    };
    let settled = request["states"].as_array().map(|states| AgentsCorrected {
        outcomes: states
            .iter()
            .map(|name| AgentOutcome { name: String::new(), path: Default::default(), state: state(name.as_str().unwrap_or_default()), detail: String::new() })
            .collect(),
    });
    let back = request["back"].as_object().map(|back| AgentsTakenBack {
        failed: back["failed"].as_array().into_iter().flatten().filter_map(|path| path.as_str().map(|path| SurrogateText::Text(path.into()))).collect(),
        unreadable_record: back["unreadable_record"].as_bool().unwrap_or_default(),
        ..AgentsTakenBack::default()
    });
    json!({"settled": agents_settled_lines(settled.as_ref()), "taken_back": agents_taken_back_line(back.as_ref())})
}

fn answer(request: &Json) -> Json {
    match text(request, "ask") {
        "edit" => return edit(request),
        "agent_edit" => return agent_edit(request),
        "agent_lines" => return agent_lines(request),
        _ => {}
    }
    let variables: BTreeMap<String, String> =
        request["env"].as_object().into_iter().flatten().map(|(key, value)| (key.clone(), value.as_str().unwrap_or_default().to_string())).collect();
    let environment = match request["env_bytes"].as_object() {
        Some(given) => Environment::from_os_variables(given.iter().filter_map(|(name, hex)| Some((name.into(), os_string_of_text(&decoded(&unhex(hex.as_str()?)?))?)))),
        None => Environment::from_variables(variables),
    };
    let stores = Stores::new(&environment);
    let rules = EditorCheck { environment: &environment };
    let agents = AgentCheck { environment: &environment };
    let done = match text(request, "ask") {
        "agents_settle" => agent_approvals::put_in_place(&agents, &stores).map(|done| agents_corrected(&done)),
        "agents_take_back" => agent_approvals::take_back(&stores).map(|back| agents_back(&back)),
        "put_in_place" => put_in_place(&rules, &stores).map(|done| corrected(&done)),
        "take_back" => take_back(&stores).map(|back| taken_back(&back)),
        _ => give_back(&stores).map(|back| taken_back(&back)),
    };
    done.unwrap_or_else(|stopped| json!({"stopped": stopped.0}))
}

/// Read hex digits into the bytes they spell, none for text that is not hex.
fn unhex(hex: &str) -> Option<Vec<u8>> {
    (0..hex.len()).step_by(2).map(|at| u8::from_str_radix(hex.get(at..at + 2)?, 16).ok()).collect()
}

fn main() {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let request: Json = serde_json::from_str(&line).unwrap_or(Json::Null);
        let _ = writeln!(out, "{}", answer(&request));
    }
}
