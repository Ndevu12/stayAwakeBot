//! Answers JSON requests, one per line: tells the operator after each of a run of passes, through a
//! stand-in notifier, and prints what was sent and whether each record was kept.

use std::cell::{Cell, RefCell};
use std::io::{self, BufRead};
use std::path::PathBuf;

use saw_cli::commands::watch::pass::PassEvent;
use saw_cli::commands::watch::teller::Teller;
use saw_platform::programs::notifications::{apple_script_run, cleaned, session_bus_run, windows_shell_run, Delivery, Notifier};
use saw_utils::json::writing::{to_string, Style};
use saw_utils::local_time::Now;
use serde_json::{json, Value};

const EVENTS: [PassEvent; 8] = [
    PassEvent::Ended,
    PassEvent::Returned,
    PassEvent::Left,
    PassEvent::Unnamed,
    PassEvent::Quiet,
    PassEvent::NotRead,
    PassEvent::PassFailed,
    PassEvent::NotRemembered,
];

/// A stand-in notifier that answers each send from the request and notes what was sent.
struct StandIn {
    answers: Vec<String>,
    sent: RefCell<Vec<Value>>,
}

impl Notifier for StandIn {
    fn send(&self, title: &str, body: &str, urgent: bool) -> Delivery {
        let mut sent = self.sent.borrow_mut();
        let answer = self.answers.get(sent.len()).map_or("sent", String::as_str);
        sent.push(json!([title, body, urgent]));
        match answer {
            "unconfirmed" => Delivery::Unconfirmed,
            "failed" => Delivery::Failed,
            "unavailable" => Delivery::Unavailable,
            _ => Delivery::Sent,
        }
    }
}

/// The argument lists each system notifier would run for one notification.
fn notifier_runs(request: &Value) -> Value {
    let (title, body, urgent) = (request["title"].as_str().unwrap_or_default(), request["body"].as_str().unwrap_or_default(), request["urgent"].as_bool().unwrap_or(false));
    json!({
        "apple": apple_script_run("/usr/bin/osascript", title, body).argv,
        "bus": session_bus_run("/usr/bin/busctl", title, body, urgent, Default::default()).argv,
        "windows": windows_shell_run("powershell.exe", title, body, "C:\\Windows").argv,
        "windows_text": [cleaned(title), cleaned(body)],
    })
}

fn answer(request: &Value) -> Value {
    if request.get("notifier").is_some() {
        return notifier_runs(request);
    }
    let notifier = StandIn { answers: request["answers"].as_array().into_iter().flatten().map(|a| a.as_str().unwrap_or_default().to_string()).collect(), sent: RefCell::new(Vec::new()) };
    let moment = Cell::new(Now { utc_microseconds: 0, local_offset_seconds: request["offset"].as_i64().unwrap_or_default() });
    let clock = || moment.get();
    let epoch = request["epoch"].as_str().unwrap_or_default().to_string();
    let new_epoch = move || epoch.clone();
    let mut teller = Teller {
        notifier: &notifier,
        record_path: PathBuf::from(request["record"].as_str().unwrap_or_default()),
        acknowledgement_path: PathBuf::from(request["acknowledgement"].as_str().unwrap_or_default()),
        clock: &clock,
        new_epoch: &new_epoch,
        held: None,
    };
    let mut kept = Vec::new();
    for pass in request["passes"].as_array().into_iter().flatten() {
        moment.set(Now { utc_microseconds: i128::from(pass["now"].as_i64().unwrap_or_default()), ..moment.get() });
        let events: Vec<PassEvent> =
            pass["kinds"].as_array().into_iter().flatten().filter_map(|kind| EVENTS.into_iter().find(|event| Some(event.name()) == kind.as_str())).collect();
        kept.push(teller.tell(&events).is_ok());
    }
    json!({"kept": kept, "sent": notifier.sent.into_inner()})
}

fn main() {
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let request: Value = serde_json::from_str(&line).expect("a JSON request");
        println!("{}", to_string(&answer(&request), Style::COMPACT).expect("the answer is JSON"));
    }
}
