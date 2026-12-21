//! Ask GitHub, through scripted answers given in JSON lines, whether a credential may rewrite a
//! repository, what protects a branch, how many forks it has and which signing keys its account
//! holds, and answer with every request sent and what each read gave.

use std::cell::RefCell;
use std::io::{self, BufRead};

use saw_platform::network::github::rewrite_authority::{fork_count, may_rewrite, ref_protection};
use saw_platform::network::github::signing_keys::signing_keys_on_github;
use saw_platform::network::{NetworkError, Request, Response};
use serde_json::{Value, json};

/// Answer one scripted case with the requests it sent and its result.
fn answer(case: &Value) -> Value {
    let answers: Vec<(u16, String)> = case["answers"].as_array().into_iter().flatten().map(|it| (it[0].as_u64().unwrap() as u16, it[1].as_str().unwrap().to_string())).collect();
    let sent = RefCell::new(Vec::new());
    let fetch = |request: &Request| -> Result<Response, NetworkError> {
        let mut sent = sent.borrow_mut();
        let (status, body) = answers.get(sent.len()).cloned().unwrap_or((404, "{}".into()));
        let headers: Vec<Value> = request.headers.iter().map(|(name, value)| json!([name.to_lowercase(), value])).collect();
        sent.push(json!({"method": request.method, "url": request.url, "headers": headers}));
        Ok(Response { status, headers: Vec::new(), body: body.into_bytes() })
    };
    let slug = case["slug"].as_str().unwrap_or_default();
    let token = case["token"].as_str();
    let result = match case["ask"].as_str().unwrap_or_default() {
        "authority" => {
            let found = may_rewrite(&fetch, slug, token, case["fallback"].as_str());
            json!([found.permitted, found.reason, found.detail, found.login, found.owner, found.conclusive])
        }
        "protection" => {
            let found = ref_protection(&fetch, slug, case["branch"].as_str().unwrap_or_default(), token);
            json!([found.protected, found.requires_signed_commits, found.allows_force_push, found.reason, found.detail])
        }
        "forks" => json!(fork_count(&fetch, slug, token)),
        _ => json!(signing_keys_on_github(&fetch, token)),
    };
    json!({"requests": sent.into_inner(), "result": result})
}

fn main() {
    for line in io::stdin().lock().lines() {
        let case: Value = serde_json::from_str(&line.unwrap()).unwrap();
        println!("{}", answer(&case));
    }
}
