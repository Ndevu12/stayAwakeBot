//! Answer questions about the editor and branch-protection checks, given as JSON lines. Used to
//! compare with `main`.

use std::cell::RefCell;
use std::io::{self, BufRead};
use std::path::{Path, PathBuf};

use saw_domains::host::editor::auto_approve::{approved_autoapprove_keys, blanket_autoapprove, catchall_autoapprove_entries, risky_autoapprove_entries};
use saw_domains::host::editor::{check_editors, grade_settings};
use saw_domains::host::editors::{Editor, Found};
use saw_domains::host::remote::branch_protection::from_settings;
use saw_domains::host::remote::{check_branch_protection, GateJob, GateProbe};
use saw_platform::network::{configuration, NetworkError, Request, Response};
use saw_utils::json::reading::loads;
use saw_utils::json::writing::{to_string, Style};
use serde_json::{json, Value};

fn texts(value: &Value) -> Vec<String> {
    value.as_array().map(|items| items.iter().filter_map(|item| item.as_str().map(String::from)).collect()).unwrap_or_default()
}

fn grade(request: &Value) -> Value {
    let text = request["text"].as_str().unwrap_or_default();
    let helpers = json!([
        blanket_autoapprove(text).unwrap(),
        catchall_autoapprove_entries(text).unwrap(),
        approved_autoapprove_keys(text).unwrap(),
        risky_autoapprove_entries(text).unwrap(),
    ]);
    json!({"issues": grade_settings(text, request["name"].as_str().unwrap_or_default()).unwrap(), "helpers": helpers})
}

fn check(request: &Value) -> Value {
    let editors: Vec<Editor> = request["editors"]
        .as_array()
        .map(|items| items.iter().map(|pair| Editor { name: pair[0].as_str().unwrap_or_default().to_string(), settings: PathBuf::from(pair[1].as_str().unwrap_or_default()) }).collect())
        .unwrap_or_default();
    let unreadable: Vec<PathBuf> = texts(&request["unreadable"]).into_iter().map(PathBuf::from).collect();
    json!(check_editors(&Found { editors, unreadable, not_modelled: texts(&request["not_modelled"]) }).unwrap())
}

fn protection(request: &Value) -> Value {
    let read = |field: &str| request[field].as_str().map(|text| loads(text).unwrap());
    let (classic, rules) = (read("classic"), read("rules"));
    let graded = from_settings(classic.as_ref(), rules.as_ref());
    json!([graded.by_classic, graded.by_ruleset, graded.required_checks, graded.held_by(), graded.settings_named()])
}

fn remote(request: &Value) -> Value {
    let seen = RefCell::new(Vec::new());
    let fetch = |sent: &Request| -> Result<Response, NetworkError> {
        configuration(sent, None, None, Path::new("received"), Path::new("headers"))?;
        let headers: Vec<(String, String)> = sent.headers.iter().map(|(name, value)| (name.to_lowercase(), value.clone())).collect();
        seen.borrow_mut().push(json!([sent.url, headers]));
        match request["answers"].get(&sent.url) {
            Some(answer) => Ok(Response { status: answer[0].as_u64().unwrap_or(0) as u16, headers: Vec::new(), body: answer[1].as_str().unwrap_or_default().as_bytes().to_vec() }),
            None => Err(NetworkError::Failed { code: Some(6), detail: "unreachable".into() }),
        }
    };
    let probe = &request["probe"];
    let probe_gate = |_: &str, _: Option<&str>| GateProbe {
        gate: probe["gate"].as_array().map(|pair| GateJob { workflow: pair[0].as_str().unwrap_or_default().into(), job: pair[1].as_str().unwrap_or_default().into() }),
        cause: probe["cause"].as_str().map(String::from),
    };
    let issues = check_branch_protection(request["slug"].as_str(), request["token"].as_str(), request["branch"].as_str().unwrap_or("main"), &fetch, &probe_gate);
    json!({"issues": issues, "requests": seen.into_inner()})
}

fn main() {
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let answer = match request["ask"].as_str().unwrap_or_default() {
            "grade" => grade(&request),
            "check" => check(&request),
            "protection" => protection(&request),
            "remote" => remote(&request),
            other => json!({"error": format!("unknown question {other}")}),
        };
        println!("{}", to_string(&answer, Style::LINE).unwrap());
    }
}
