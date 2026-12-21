//! Answer questions about fix branch names and the arrival record, given as JSON lines.

use std::collections::BTreeMap;
use std::io::{self, BufRead};
use std::path::{Path, PathBuf};

use saw_act::fix::arrival_decisions::{Decision, add_decisions, keep_decisions, put_back, read_decisions, saved_state};
use saw_act::fix::arrival_record::{Record, keep_only, read_all, write};
use saw_act::fix::branches::{choose_fix_branch, fix_branch_for, passed_over_fix_branches};
use saw_git::naming::ref_safe_segment;
use saw_model::fix_branch::is_fix_branch;
use saw_model::fix_report::questions::{ArrivedFile, DeliveryQuestion};
use saw_platform::env::Environment;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::quoting::quoted_code_points;
use serde_json::{Value, json};

fn text(value: &Value, key: &str) -> String {
    value[key].as_str().unwrap_or_default().to_string()
}

fn texts(value: &Value, key: &str) -> Vec<String> {
    value[key].as_array().into_iter().flatten().filter_map(Value::as_str).map(String::from).collect()
}

/// Quote text for the answer, each lone surrogate escaped.
fn as_json(text: &SurrogateText) -> String {
    quoted_code_points(&text.code_points(), true)
}

fn delivery(value: &Value) -> DeliveryQuestion {
    let files = value["files"].as_array().into_iter().flatten().map(|it| ArrivedFile { path: SurrogateText::from(it[0].as_str().unwrap()), blob: it[1].as_str().unwrap().into() });
    DeliveryQuestion {
        commit: text(value, "commit"), date: text(value, "date").into(), subject: text(value, "subject").into(),
        removing: texts(value, "removing").into_iter().map(SurrogateText::from).collect(), files: files.collect(),
        recorded: value["recorded"].as_bool().unwrap_or(false), known_as: texts(value, "known_as"), ..Default::default()
    }
}

fn delivery_json(question: &DeliveryQuestion) -> Value {
    let files: Vec<Value> = question.files.iter().map(|it| json!([as_json(&it.path), it.blob])).collect();
    let removing: Vec<String> = question.removing.iter().map(as_json).collect();
    json!({"commit": question.commit, "date": as_json(&question.date), "subject": as_json(&question.subject), "removing": removing, "files": files,
           "recorded": question.recorded, "known_as": question.known_as})
}

fn deliveries(request: &Value) -> Vec<DeliveryQuestion> {
    request["deliveries"].as_array().into_iter().flatten().map(delivery).collect()
}

fn decisions(request: &Value) -> Vec<Decision> {
    let decision = |it: &Value| Decision { path: text(it, "path").into(), blob: text(it, "blob"), forms: texts(it, "forms"), decision: text(it, "decision") };
    request["decisions"].as_array().into_iter().flatten().map(decision).collect()
}

fn shown(path: &Path, home: &Path) -> String {
    path.strip_prefix(home).unwrap_or(path).to_string_lossy().into_owned()
}

fn record(request: &Value, env: &Environment, home: &Path) -> Value {
    let slug = text(request, "slug");
    match text(request, "op").as_str() {
        "write" => json!(write(&home.join(text(request, "folder")), &deliveries(request)).map(|path| shown(&path, home))),
        "read_all" => {
            let (records, unreadable) = read_all(env, &slug);
            let records: Vec<Value> = records.iter().map(|it| json!({"source": shown(&it.source, home), "deliveries": it.deliveries.iter().map(delivery_json).collect::<Vec<_>>()})).collect();
            json!({"records": records, "unreadable": unreadable.iter().map(|it| shown(it, home)).collect::<Vec<_>>()})
        }
        "keep_only" => json!(keep_only(&Record { source: home.join(text(request, "source")), deliveries: Vec::new() }, &deliveries(request))),
        "read_decisions" => {
            let (found, read) = read_decisions(env, &slug);
            let found: Vec<Value> = found.iter().map(|it| json!({"path": as_json(&it.path), "blob": it.blob, "forms": it.forms, "decision": it.decision})).collect();
            json!({"decisions": found, "read": read})
        }
        "add_decisions" => json!(add_decisions(env, &slug, &decisions(request))),
        "keep_decisions" => json!(keep_decisions(env, &slug, &decisions(request))),
        "save_then_put_back" => {
            let Some(saved) = saved_state(env, &slug) else { return json!(null) };
            let names: Vec<String> = saved.keys().map(|it| shown(it, home)).collect();
            let changed = keep_decisions(env, &slug, &decisions(request));
            let wrote = write(&home.join(text(request, "folder")), &deliveries(request)).is_some();
            json!({"saved": names, "changed": changed, "wrote": wrote, "put_back": put_back(env, &slug, &saved)})
        }
        other => json!({"unknown": other}),
    }
}

fn answer(request: &Value) -> Value {
    let limit = request["limit"].as_u64().unwrap_or(20) as usize;
    match text(request, "ask").as_str() {
        "segment" => json!(ref_safe_segment(&text(request, "text"), limit, &text(request, "fallback"))),
        "fix_branch" => {
            let base = text(request, "base");
            json!({"branch": fix_branch_for(&base), "is_fix_branch": is_fix_branch(&base)})
        }
        "choose" => {
            let (existing, forwardable) = (texts(request, "existing"), texts(request, "fast_forwardable"));
            let base = text(request, "base");
            let chosen = choose_fix_branch(&base, &mut |name| existing.iter().any(|it| it == name), &mut |name| forwardable.iter().any(|it| it == name), limit);
            json!({"chosen": chosen, "passed_over": passed_over_fix_branches(&base, &chosen, limit), "passed_over_other": passed_over_fix_branches(&base, &text(request, "other"), limit)})
        }
        "record" => {
            let home = PathBuf::from(text(request, "home"));
            let env = Environment::from_variables(BTreeMap::from([("XDG_STATE_HOME".to_string(), home.to_string_lossy().into_owned()), ("HOME".to_string(), home.to_string_lossy().into_owned())]));
            record(request, &env, &home)
        }
        other => json!({"unknown": other}),
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.unwrap()).unwrap();
        println!("{}", answer(&request));
    }
}
