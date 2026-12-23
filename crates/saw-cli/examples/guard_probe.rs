//! Runs the `saw guard` line each JSON request on standard input gives, with the request's GitHub
//! answers and sign-in, and prints both streams' bytes in hex, the status and the requests sent.

use std::io::{self, BufRead, Write};
use std::sync::Mutex;

use serde_json::{Value as Json, json};

use saw_cli::arguments::{self, Outcome};
use saw_cli::commands;
use saw_cli::commands::guard::{self, GuardRun};
use saw_platform::env::Environment;
use saw_platform::network::github::sign_in::{SignIn, TokenSource};
use saw_platform::network::{NetworkError, Request, Response};

/// The sign-in a request names: its token and where it came from.
fn sign_in_of(request: &Json) -> SignIn {
    let source = match request["source"].as_str() {
        Some("github-app") => Some(TokenSource::GithubApp),
        Some("gh") => Some(TokenSource::Gh),
        Some(_) => Some(TokenSource::Variable("GH_SECURITY_TOKEN")),
        None => None,
    };
    SignIn { token: request["token"].as_str().map(String::from), source, reported: Vec::new() }
}

/// Give the token a request scripts for a repository, or why none reaches it, the base token when it scripts none.
fn acting_token_of(scripted: &Json, base: Option<&str>, slug: Option<&str>) -> (Option<String>, Option<String>) {
    let scripted = &scripted[slug.unwrap_or_default()];
    match scripted["refused"].as_str() {
        Some(why) => (None, Some(why.to_string())),
        None => (scripted.as_str().or(base).map(String::from), None),
    }
}

/// Answer each request from the script by its method and address, a 404 for one the script does
/// not name, and keep what each request asked.
fn scripted<'a>(answers: &'a Json, asked: &'a Mutex<Vec<Json>>) -> impl Fn(&Request) -> Result<Response, NetworkError> + Sync + 'a {
    move |request| {
        let body = request.body.as_ref().map(|body| String::from_utf8_lossy(body).into_owned());
        let mut headers: Vec<(String, String)> = request.headers.iter().map(|(name, value)| (name.to_lowercase(), value.clone())).collect();
        headers.sort();
        asked.lock().unwrap().push(json!({"method": request.method, "url": request.url, "headers": headers, "body": body}));
        let answer = &answers[format!("{} {}", request.method, request.url)];
        if let Some(why) = answer["fail"].as_str() {
            return Err(NetworkError::Failed { code: None, detail: why.to_string() });
        }
        let status = u16::try_from(answer["status"].as_u64().unwrap_or(404)).unwrap_or(404);
        let headers = answer["headers"].as_object().into_iter().flatten().filter_map(|(name, value)| Some((name.clone(), value.as_str()?.to_string()))).collect();
        Ok(Response { status, headers, body: answer["body"].as_str().unwrap_or_default().as_bytes().to_vec() })
    }
}

/// Write bytes as hex, two digits a byte.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn answer(request: &Json, environment: &Environment) -> Json {
    let argv: Vec<String> = request["argv"].as_array().into_iter().flatten().filter_map(|word| word.as_str().map(String::from)).collect();
    let Ok(Outcome::Run(parsed)) = arguments::parse(&commands::root(), &argv) else { return json!({"refused": true}) };
    let asked = Mutex::new(Vec::new());
    let transport = scripted(&request["answers"], &asked);
    let sign_in = || sign_in_of(request);
    let needs = GuardRun {
        environment,
        output_is_terminal: request["output_is_terminal"].as_bool().unwrap_or(false),
        error_is_terminal: request["error_is_terminal"].as_bool().unwrap_or(false),
        transport: &transport,
        sign_in: &sign_in,
        acting_token: &|base, _, slug| acting_token_of(&request["acting"], base, slug),
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = guard::run(&parsed, &needs, &mut out, &mut err);
    let requests = asked.lock().unwrap().clone();
    json!({"stdout": hex(&out), "stderr": hex(&err), "status": status, "requests": requests})
}

fn main() {
    let environment = Environment::from_process();
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let request: Json = serde_json::from_str(&line).unwrap_or(Json::Null);
        let _ = writeln!(out, "{}", answer(&request, &environment));
    }
}
