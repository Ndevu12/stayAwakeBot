//! Answers JSON requests, one per line: puts `saw watch` in place, takes it back or says where it
//! stands through stand-ins, and prints what it said and each service manager command.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, BufRead};
use std::path::{Path, PathBuf};

use saw_cli::commands::watch::in_place::{put_in_place, status_document, status_text, take_back, WatchFiles};
use saw_platform::programs::notifications::{Delivery, Notifier};
use saw_platform::programs::Runner;
use saw_platform::services::{Manager, Platform};
use saw_platform::watch::schedule::Placing;
use saw_utils::json::writing::{to_string, Style};
use serde_json::{json, Value};

/// A stand-in service manager program: answers each command by its verb and notes it.
struct StandInManager {
    answers: BTreeMap<String, i32>,
    calls: RefCell<Vec<Vec<String>>>,
}

impl Runner for StandInManager {
    fn run(&self, argv: &[String], _env: Option<&BTreeMap<OsString, OsString>>) -> io::Result<Option<i32>> {
        self.calls.borrow_mut().push(argv.to_vec());
        let verb = argv.iter().skip(1).find(|word| !word.starts_with('-')).cloned().unwrap_or_default();
        Ok(Some(self.answers.get(&verb).copied().unwrap_or(0)))
    }
}

/// A stand-in notifier giving the delivery the request names.
struct StandInNotifier(Delivery);

impl Notifier for StandInNotifier {
    fn send(&self, _title: &str, _body: &str, _urgent: bool) -> Delivery {
        self.0
    }
}

fn text<'r>(request: &'r Value, field: &str) -> &'r str {
    request[field].as_str().unwrap_or_default()
}

fn answer(request: &Value) -> Value {
    let runner = StandInManager {
        answers: request["manager"].as_object().into_iter().flatten().map(|(verb, code)| (verb.clone(), code.as_i64().unwrap_or(0) as i32)).collect(),
        calls: RefCell::new(Vec::new()),
    };
    let manager = Manager { platform: Platform::Systemd, program: PathBuf::from("/usr/bin/systemctl"), account: Some(1000), env: None };
    let own_program: Vec<String> = request["program"].as_array().into_iter().flatten().map(|word| word.as_str().unwrap_or_default().to_string()).collect();
    let (item, install_record) = (PathBuf::from(text(request, "item")), PathBuf::from(text(request, "install_record")));
    let placing = Placing { item: &item, install_record: &install_record, own_program: &own_program, manager: Some(&manager), runner: &runner };
    let (record, acknowledgement) = (PathBuf::from(text(request, "record")), PathBuf::from(text(request, "acknowledgement")));
    let files = WatchFiles { record: &record, acknowledgement: &acknowledgement, now: request["now"].as_f64().unwrap_or_default() };
    let notifier = StandInNotifier(match text(request, "notifier") {
        "unconfirmed" => Delivery::Unconfirmed,
        "failed" => Delivery::Failed,
        "unavailable" => Delivery::Unavailable,
        _ => Delivery::Sent,
    });
    let (status, printed) = match text(request, "ask") {
        "stop" => take_back(&placing),
        "status" => status_text(&placing, &files),
        "status-json" => {
            let (status, document) = status_document(&placing, &files);
            (status, to_string(&document, Style::INDENTED).unwrap_or_default())
        }
        _ => {
            let (status, lines) = put_in_place(&placing, Path::new(text(request, "home")), &notifier);
            (status, lines.join("\n"))
        }
    };
    json!({"status": status, "printed": printed, "calls": runner.calls.into_inner()})
}

fn main() {
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let request: Value = serde_json::from_str(&line).expect("a JSON request");
        println!("{}", to_string(&answer(&request), Style::COMPACT).expect("the answer is JSON"));
    }
}
