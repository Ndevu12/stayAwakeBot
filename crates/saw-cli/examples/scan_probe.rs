//! Runs the `saw scan` line each JSON request on standard input gives, in this process's environment
//! and folder, with the request's clock, release and terminals. Prints both streams and the status.

use std::io::{self, BufRead, Write};
use std::sync::OnceLock;

use serde_json::{Value as Json, json};

use saw_cli::arguments::{self, Outcome};
use saw_cli::commands;
use saw_cli::commands::scan::{self, ScanRun};
use saw_platform::env::Environment;
use saw_utils::local_time::Now;

static NOW: OnceLock<Now> = OnceLock::new();

fn fixed_clock() -> io::Result<Now> {
    NOW.get().copied().ok_or_else(|| io::Error::other("no moment was given"))
}

fn answer(request: &Json, environment: &Environment) -> Json {
    let argv: Vec<String> = request["argv"].as_array().into_iter().flatten().filter_map(|word| word.as_str().map(String::from)).collect();
    let Ok(Outcome::Run(parsed)) = arguments::parse(&commands::root(), &argv) else { return json!({"refused": true}) };
    let now = Now { utc_microseconds: i128::from(request["now"][0].as_i64().unwrap_or_default()), local_offset_seconds: request["now"][1].as_i64().unwrap_or_default() };
    let _ = NOW.set(now);
    let needs = ScanRun {
        environment,
        now,
        clock: fixed_clock,
        output_is_terminal: request["output_is_terminal"].as_bool().unwrap_or(false),
        error_is_terminal: request["error_is_terminal"].as_bool().unwrap_or(false),
        release: request["release"].as_str().unwrap_or_default(),
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = scan::run(&parsed, &needs, &mut out, &mut err);
    json!({"stdout": String::from_utf8_lossy(&out), "stderr": String::from_utf8_lossy(&err), "status": status})
}

fn main() {
    let environment = Environment::from_process();
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let request: Json = serde_json::from_str(&line).unwrap_or(Json::Null);
        let _ = writeln!(out, "{}", answer(&request, &environment));
    }
}
