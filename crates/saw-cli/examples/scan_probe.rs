//! Runs the `saw scan` line each JSON request on standard input gives, in this process's environment
//! and folder, with the request's clock, release and terminals. Prints both streams and the status.
//! A request in the one argument runs on this process's own streams, its status the exit status.

use std::io::{self, BufRead, Write};
use std::sync::OnceLock;

use serde_json::{Value as Json, json};

use saw_cli::arguments::{self, Outcome};
use saw_cli::commands;
use saw_cli::commands::scan::{self, ScanRun};
use saw_platform::env::Environment;
use saw_platform::programs::ExitCode;
use saw_platform::programs::pager::SystemPager;
use saw_platform::search_paths::SearchRules;
use saw_platform::terminal::StandardStream;
use saw_utils::local_time::Now;

static NOW: OnceLock<Now> = OnceLock::new();

fn fixed_clock() -> io::Result<Now> {
    NOW.get().copied().ok_or_else(|| io::Error::other("no moment was given"))
}

/// Run a request's line on some streams and the terminals it names, or on this process's own for an
/// attached run, giving the status, None for a line the parser refuses.
fn status_of(request: &Json, environment: &Environment, attached: bool, out: &mut dyn Write, err: &mut (dyn Write + Send)) -> Option<u8> {
    let argv: Vec<String> = request["argv"].as_array().into_iter().flatten().filter_map(|word| word.as_str().map(String::from)).collect();
    let Ok(Outcome::Run(parsed)) = arguments::parse(&commands::root(), &argv) else { return None };
    let now = Now { utc_microseconds: i128::from(request["now"][0].as_i64().unwrap_or_default()), local_offset_seconds: request["now"][1].as_i64().unwrap_or_default() };
    let _ = NOW.set(now);
    let pager = SystemPager::new(environment, SearchRules::for_this_process(environment));
    let terminal = |named: &str, stream: StandardStream| if attached { stream.is_terminal() } else { request[named].as_bool().unwrap_or(false) };
    let needs = ScanRun {
        environment,
        now,
        clock: fixed_clock,
        output_is_terminal: terminal("output_is_terminal", StandardStream::Output),
        error_is_terminal: terminal("error_is_terminal", StandardStream::Error),
        release: request["release"].as_str().unwrap_or_default(),
        pager: &pager,
    };
    Some(scan::run(&parsed, &needs, out, err))
}

fn answer(request: &Json, environment: &Environment) -> Json {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let Some(status) = status_of(request, environment, false, &mut out, &mut err) else { return json!({"refused": true}) };
    json!({"stdout": String::from_utf8_lossy(&out), "stderr": String::from_utf8_lossy(&err), "status": status})
}

fn main() -> ExitCode {
    let environment = Environment::from_process();
    if let Some(given) = std::env::args().nth(1) {
        let request: Json = serde_json::from_str(&given).unwrap_or(Json::Null);
        return ExitCode::from(status_of(&request, &environment, true, &mut io::stdout().lock(), &mut io::stderr()).unwrap_or(2));
    }
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let request: Json = serde_json::from_str(&line).unwrap_or(Json::Null);
        let _ = writeln!(out, "{}", answer(&request, &environment));
    }
    ExitCode::SUCCESS
}
