//! Sends the alerts of the scan results in each JSON request on standard input, each request answered
//! from its script. Prints both streams and the requests made.

use std::cell::RefCell;
use std::io::{self, BufRead, Write};

use serde_json::{Value as Json, json};

use saw_model::scan_report::{ScanReport, ScanResult};
use saw_platform::network::{NetworkError, Request, Response};
use saw_present::scan_output::alerts::{AlertSettings, Alerting, send_alerts};
use saw_utils::local_time::Now;

fn answer(request: &Json) -> Json {
    let results: Vec<ScanResult> = match serde_json::from_value(request["results"].clone()) {
        Ok(results) => results,
        Err(error) => return json!({"refused": error.to_string()}),
    };
    let report = ScanReport { generated_at: String::new(), results, unused_allowlist_rules: Vec::new() };
    let text = |name: &str| request[name].as_str().map(String::from);
    let repository = request["repository"].as_array().and_then(|pair| Some((pair.first()?.as_str()?.to_string(), pair.get(1)?.as_str()?.to_string())));
    let now = Now { utc_microseconds: i128::from(request["now"][0].as_i64().unwrap_or_default()), local_offset_seconds: request["now"][1].as_i64().unwrap_or_default() };
    let settings = AlertSettings { token: text("token"), repository, slack_webhook: text("webhook"), now };
    let answers = request["answers"].as_array().cloned().unwrap_or_default();
    let asked = RefCell::new(Vec::new());
    let transport = scripted(&answers, &asked);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let sent = send_alerts(&report, &Alerting { settings: &settings, fetch: &transport }, &mut out, &mut err);
    drop(transport);
    if let Err(error) = sent {
        return json!({"refused": error.to_string()});
    }
    json!({"stdout": String::from_utf8_lossy(&out), "stderr": String::from_utf8_lossy(&err), "requests": asked.into_inner()})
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

fn main() {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let request: Json = serde_json::from_str(&line).unwrap_or(Json::Null);
        let _ = writeln!(out, "{}", answer(&request));
    }
}
