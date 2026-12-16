//! Runs each `saw audit` line read as JSON with its environment and moment, signed out and offline,
//! and prints what the run wrote and its exit status, to compare with `main`.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};

use serde_json::{Value as Json, json};

use saw_cli::arguments::{self, Outcome};
use saw_cli::commands;
use saw_cli::commands::audit::{self, AuditRun};
use saw_cli::commands::scan::signed_out;
use saw_platform::env::Environment;
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::programs::SystemRunner;
use saw_platform::watch::schedule::MANAGER_TIME_LIMIT;
use saw_utils::local_time::Now;

fn refused(_: &Request) -> Result<Response, NetworkError> {
    Err(NetworkError::Failed { code: None, detail: "the probe reaches no host".to_string() })
}

fn answer(request: &Json) -> Json {
    let argv: Vec<String> = request["argv"].as_array().into_iter().flatten().filter_map(|word| word.as_str().map(String::from)).collect();
    let Ok(Outcome::Run(parsed)) = arguments::parse(&commands::root(), &argv) else { return json!({"refused": true}) };
    let variables: BTreeMap<String, String> =
        request["env"].as_object().into_iter().flatten().map(|(name, value)| (name.clone(), value.as_str().unwrap_or_default().to_string())).collect();
    let environment = Environment::from_variables(variables);
    let now = Now { utc_microseconds: i128::from(request["now"][0].as_i64().unwrap_or_default()), local_offset_seconds: request["now"][1].as_i64().unwrap_or_default() };
    let seconds = now.utc_microseconds as f64 / 1e6;
    let needs = AuditRun {
        environment: &environment,
        now,
        output_is_terminal: false,
        error_is_terminal: false,
        transport: &refused,
        sign_in: &signed_out,
        runner: &SystemRunner { timeout: MANAGER_TIME_LIMIT },
        clock: &|| seconds,
        own_program: Vec::new(),
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = audit::run(&parsed, &needs, &mut out, &mut err);
    json!({"stdout": String::from_utf8_lossy(&out), "stderr": String::from_utf8_lossy(&err), "status": status})
}

fn main() {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let request: Json = serde_json::from_str(&line).unwrap_or(Json::Null);
        let _ = writeln!(out, "{}", answer(&request));
    }
}
