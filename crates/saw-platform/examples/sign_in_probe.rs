//! Answer GitHub sign-in questions given as JSON lines, with GitHub's API stood in for and the App's
//! signer stood in for unless a case asks for openssl. Used to compare with `main`.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{self, BufRead};

use saw_platform::env::Environment;
use saw_platform::network::github::app_installation::{AppMinting, Rs256Signer};
use saw_platform::network::github::sign_in::{gh_installed, no_credential_hint, resolve_token, GH_TIME_LIMIT, GITHUB_HOST};
use saw_platform::network::github::API;
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::openssl::rs256::OpensslSigner;
use saw_platform::programs::SystemAsker;
use serde_json::{json, Value};

/// Stands in for the signer: refuses a key holding BROKEN, and answers a fixed signature for any other.
struct StandInSigner;

impl Rs256Signer for StandInSigner {
    fn sign(&self, private_key_pem: &str, _message: &[u8]) -> Result<Vec<u8>, String> {
        if private_key_pem.contains("BROKEN") {
            return Err("the stand-in cannot sign with this key".into());
        }
        Ok(b"stand-in signature".to_vec())
    }
}

fn environment(case: &Value) -> Environment {
    let variables: BTreeMap<String, String> =
        case["env"].as_object().into_iter().flatten().map(|(name, value)| (name.clone(), value.as_str().unwrap_or_default().to_string())).collect();
    Environment::from_variables(variables)
}

/// Answer a request from the case's table of answers, keyed by method and API path.
fn answer_from(answers: &Value, request: &Request) -> Result<Response, NetworkError> {
    let path = request.url.strip_prefix(API).unwrap_or(&request.url);
    let answer = &answers[format!("{} {path}", request.method)];
    if let Some(detail) = answer["network"].as_str() {
        return Err(NetworkError::Failed { code: Some(6), detail: detail.to_string() });
    }
    let status = answer["status"].as_u64().unwrap_or(404) as u16;
    let body = answer["body"].as_str().unwrap_or(r#"{"message": "Not Found"}"#).as_bytes().to_vec();
    Ok(Response { status, headers: Vec::new(), body })
}

fn resolved(case: &Value) -> Value {
    let env = environment(case);
    let calls = RefCell::new(Vec::new());
    let fetch = |request: &Request| {
        let path = request.url.strip_prefix(API).unwrap_or(&request.url).to_string();
        let authorization = request.headers.iter().find(|(name, _)| name == "Authorization").map(|(_, value)| value.clone());
        calls.borrow_mut().push(json!([request.method, path, authorization]));
        answer_from(&case["answers"], request)
    };
    let openssl = OpensslSigner::found(&env, None, &[]);
    let signer: &dyn Rs256Signer = if case["signer"] == "openssl" { &openssl } else { &StandInSigner };
    let app = AppMinting { env: &env, fetch: &fetch, signer, now_seconds: case["now"].as_i64().unwrap_or(0) };
    let asker = SystemAsker { timeout: GH_TIME_LIMIT };
    let found = resolve_token(&env, &asker, &app, GITHUB_HOST);
    json!({
        "token": found.token,
        "source": found.source.map(|source| source.as_str()),
        "reported": found.reported,
        "calls": calls.into_inner(),
    })
}

fn main() {
    for line in io::stdin().lock().lines() {
        let case: Value = serde_json::from_str(&line.expect("a request line")).expect("a JSON request");
        let answer = match case["ask"].as_str().unwrap_or_default() {
            "resolve" => resolved(&case),
            "hint" => {
                let env = environment(&case);
                json!({ "hint": no_credential_hint(case["action"].as_str().unwrap_or_default(), &env), "installed": gh_installed(&env) })
            }
            other => json!({ "unknown_question": other }),
        };
        println!("{answer}");
    }
}
