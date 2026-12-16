//! Answers JSON requests, one per line: places, takes back or gives back the editor controls under a
//! request's environment, or makes one settings edit, and prints what it did.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};

use serde_json::{Value as Json, json};

use saw_act::editor_controls::{give_back, put_in_place, take_back};
use saw_cli::commands::harden::editor_rules::EditorCheck;
use saw_model::editor_controls::{EditorsCorrected, EditorsTakenBack};
use saw_platform::env::Environment;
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

fn answer(request: &Json) -> Json {
    if request["ask"] == "edit" {
        return edit(request);
    }
    let variables: BTreeMap<String, String> =
        request["env"].as_object().into_iter().flatten().map(|(key, value)| (key.clone(), value.as_str().unwrap_or_default().to_string())).collect();
    let environment = Environment::from_variables(variables);
    let stores = Stores::new(&environment);
    let rules = EditorCheck { environment: &environment };
    let done = match text(request, "ask") {
        "put_in_place" => put_in_place(&rules, &stores).map(|done| corrected(&done)),
        "take_back" => take_back(&stores).map(|back| taken_back(&back)),
        _ => give_back(&stores).map(|back| taken_back(&back)),
    };
    done.unwrap_or_else(|stopped| json!({"stopped": stopped.0}))
}

fn main() {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let request: Json = serde_json::from_str(&line).unwrap_or(Json::Null);
        let _ = writeln!(out, "{}", answer(&request));
    }
}
