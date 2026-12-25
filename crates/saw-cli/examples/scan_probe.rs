//! Runs the `saw scan` line each JSON request on standard input gives, in this process's environment
//! and folder, with the request's clock, release and terminals. Prints both streams and the status.
//! A request in the one argument runs on this process's own streams, its status the exit status.

use std::cell::RefCell;
use std::io::{self, BufRead, Write};
use std::sync::{Arc, OnceLock};

use serde_json::{Value as Json, json};

use saw_cli::arguments::{self, Outcome};
use saw_cli::commands;
use saw_cli::commands::scan::{self, ScanRun};
use saw_platform::env::Environment;
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::programs::ExitCode;
use saw_platform::programs::auditors::{AUDITOR_TIME_LIMIT, SystemAuditors};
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
fn status_of(request: &Json, environment: &Environment, attached: bool, asked: &RefCell<Vec<Json>>, out: &mut dyn Write, err: &mut (dyn Write + Send)) -> Option<u8> {
    let argv: Vec<String> = request["argv"].as_array().into_iter().flatten().filter_map(|word| word.as_str().map(String::from)).collect();
    let Ok(Outcome::Run(parsed)) = arguments::parse(&commands::root(), &argv) else { return None };
    let now = Now { utc_microseconds: i128::from(request["now"][0].as_i64().unwrap_or_default()), local_offset_seconds: request["now"][1].as_i64().unwrap_or_default() };
    let _ = NOW.set(now);
    let pager = SystemPager::new(environment, SearchRules::for_this_process(environment));
    let terminal = |named: &str, stream: StandardStream| if attached { stream.is_terminal() } else { request[named].as_bool().unwrap_or(false) };
    let answers = request["answers"].as_array().cloned().unwrap_or_default();
    let transport = scripted(&answers, asked);
    let sign_in = || scan::github_sign_in(environment, &transport, now);
    let needs = ScanRun {
        environment,
        now,
        clock: fixed_clock,
        output_is_terminal: terminal("output_is_terminal", StandardStream::Output),
        error_is_terminal: terminal("error_is_terminal", StandardStream::Error),
        release: request["release"].as_str().unwrap_or_default(),
        pager: &pager,
        transport: &transport,
        auditors: Arc::new(SystemAuditors::new(&environment, &SearchRules::for_this_process(&environment), AUDITOR_TIME_LIMIT)),
        sign_in: &sign_in,
        verdict_heard: &|_, _| {},
    };
    Some(scan::run(&parsed, &needs, out, err))
}

fn answer(request: &Json, environment: &Environment) -> Json {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let asked = RefCell::new(Vec::new());
    let Some(status) = status_of(request, environment, false, &asked, &mut out, &mut err) else { return json!({"refused": true}) };
    let mut answer = json!({"stdout": String::from_utf8_lossy(&out), "stderr": String::from_utf8_lossy(&err), "status": status});
    if request.get("answers").is_some() {
        answer["requests"] = Json::Array(asked.into_inner());
    }
    answer
}

fn main() -> ExitCode {
    let environment = Environment::from_process();
    if let Some(given) = std::env::args().nth(1) {
        let request: Json = serde_json::from_str(&given).unwrap_or(Json::Null);
        return ExitCode::from(status_of(&request, &environment, true, &RefCell::new(Vec::new()), &mut io::stdout().lock(), &mut io::stderr()).unwrap_or(2));
    }
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let request: Json = serde_json::from_str(&line).unwrap_or(Json::Null);
        let _ = writeln!(out, "{}", answer(&request, &environment));
    }
    ExitCode::SUCCESS
}

/// Answer each request from the request's script in turn, a 200 with no body once it runs out, and
/// keep what each request asked. An answer naming `fail` gives no answer.
fn scripted<'a>(answers: &'a [Json], asked: &'a RefCell<Vec<Json>>) -> impl Fn(&Request) -> Result<Response, NetworkError> + 'a {
    move |request| {
        let mut asked = asked.borrow_mut();
        let answer = answers.get(asked.len()).cloned().unwrap_or(Json::Null);
        let body = request.body.as_ref().map(|body| String::from_utf8_lossy(body).into_owned());
        asked.push(json!({"method": request.method, "url": request.url, "headers": request.headers, "body": body, "timeout": request.timeout.as_secs()}));
        if let Some(why) = answer["fail"].as_str() {
            return Err(NetworkError::Failed { code: None, detail: why.to_string() });
        }
        let status = u16::try_from(answer["status"].as_u64().unwrap_or(200)).unwrap_or(200);
        Ok(Response { status, headers: Vec::new(), body: answer["body"].as_str().unwrap_or_default().as_bytes().to_vec() })
    }
}
