//! Answer questions about finding and grading the SAW Guard gate, given as JSON lines. Used to
//! compare with `main`.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{self, BufRead};
use std::path::Path;

use saw_domains::gate::{find_saw_guard, find_saw_guard_refs, grade_config, probe_remote_gate, SawGuardRef};
use saw_platform::network::{configuration, NetworkError, Request, Response};
use saw_utils::data_value::Value as DataValue;
use saw_utils::encodings::surrogate_text::SurrogateText;
use serde_json::{json, Value};

fn repr(value: Option<&DataValue>) -> String {
    value.map_or_else(|| "None".to_string(), DataValue::repr_text)
}

fn described(gate: &SawGuardRef) -> Value {
    let config = grade_config(gate);
    json!({
        "ref": [gate.workflow.with_surrogates_replaced(), gate.job, gate.action_ref, gate.pin.as_str(), repr(gate.inputs.as_ref()), repr(gate.job_permissions.as_ref()), gate.guards_changes],
        "config": [config.ignored_inputs, config.reports_nothing, config.standing_write, config.report_only, config.unresolved,
                   config.write_unstated, config.degraded(), config.unknown(), config.needs_rewriting()],
    })
}

fn workflows(request: &Value) -> BTreeMap<SurrogateText, String> {
    request["workflows"].as_object().map(|named| named.iter().map(|(path, text)| (SurrogateText::from(path), text.as_str().unwrap_or_default().to_string())).collect()).unwrap_or_default()
}

fn refs(request: &Value) -> Value {
    let workflows = workflows(request);
    let found: Vec<Value> = find_saw_guard_refs(&workflows).iter().map(described).collect();
    json!({"refs": found, "picked": find_saw_guard(&workflows).as_ref().map(described)})
}

fn bytes_of(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2).map(|at| u8::from_str_radix(&hex[2 * at..2 * at + 2], 16).unwrap_or(0)).collect()
}

fn probe(request: &Value) -> Value {
    let seen = RefCell::new(Vec::new());
    let fetch = |sent: &Request| -> Result<Response, NetworkError> {
        configuration(sent, None, None, Path::new("received"), Path::new("headers"))?;
        let mut headers: Vec<(String, String)> = sent.headers.iter().map(|(name, value)| (name.to_lowercase(), value.clone())).collect();
        headers.sort();
        seen.borrow_mut().push(json!([sent.method, sent.url, headers, sent.timeout.as_secs()]));
        let Some(answer) = request["answers"].get(&sent.url) else {
            return Err(NetworkError::Failed { code: Some(6), detail: "unreachable".into() });
        };
        let headers = answer[2].as_object().map(|named| named.iter().map(|(name, value)| (name.clone(), value.as_str().unwrap_or_default().to_string())).collect()).unwrap_or_default();
        Ok(Response { status: answer[0].as_u64().unwrap_or(0) as u16, headers, body: bytes_of(answer[1].as_str().unwrap_or_default()) })
    };
    let found = probe_remote_gate(request["slug"].as_str().unwrap_or_default(), request["token"].as_str(), &fetch);
    json!({"gate": found.gate.as_ref().map(described), "cause": found.cause.map(|cause| cause.as_str()), "requests": seen.into_inner()})
}

fn main() {
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let answer = match request["ask"].as_str().unwrap_or_default() {
            "refs" => refs(&request),
            "probe" => probe(&request),
            other => json!({"error": format!("unknown question {other}")}),
        };
        println!("{answer}");
    }
}
