//! Answer questions about `saw watch`'s own files and the self-check that reads them, given as JSON
//! lines. Used to compare with `main`.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, BufRead};
use std::path::{Path, PathBuf};

use saw_domains::host::watch_on_this_machine::{settled, stale, still_open, WatchOnThisMachine};
use saw_domains::host::watching::{check_self_check, OpenMatter};
use saw_platform::env::Environment;
use saw_platform::programs::Runner;
use saw_platform::sandbox::stores::Stores;
use saw_platform::services::{Manager, Platform};
use saw_platform::watch::acknowledgement::{acknowledgement_path, load_acknowledgement};
use saw_platform::watch::record::{load, record_path, shared_folder_with_home};
use saw_platform::watch::schedule::{is_running, item_text, placed_since, recorded, verdict, was_placed};
use saw_utils::data_value::Value as DataValue;
use saw_utils::json::value_writing::dumps;
use saw_utils::json::writing::{to_string, Style};
use serde_json::{json, Value};

/// Answers the service manager's questions from a table keyed by the command's words, recording
/// each command asked.
struct TableRunner<'a> {
    answers: &'a Value,
    asked: RefCell<Vec<Vec<String>>>,
}

impl Runner for TableRunner<'_> {
    fn run(&self, argv: &[String], _env: Option<&BTreeMap<OsString, OsString>>) -> io::Result<Option<i32>> {
        self.asked.borrow_mut().push(argv.to_vec());
        match &self.answers[argv.join(" ")] {
            Value::Number(code) => Ok(code.as_i64().map(|code| code as i32)),
            _ => Err(io::Error::other("could not start")),
        }
    }
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_string()
}

fn path(value: &Value) -> PathBuf {
    PathBuf::from(text(value))
}

fn words(value: &Value) -> Vec<String> {
    value.as_array().map(|items| items.iter().map(text).collect()).unwrap_or_default()
}

fn written(value: &DataValue) -> Value {
    dumps(value).map_or(Value::Null, Value::String)
}

fn kind(matter: OpenMatter) -> &'static str {
    match matter {
        OpenMatter::CameBack => "came-back",
        OpenMatter::NotStopped => "not-stopped",
        OpenMatter::NotChecking => "not-checking",
        OpenMatter::NotShown => "not-shown",
        OpenMatter::RecordUnread => "record-unread",
    }
}

fn manager(request: &Value) -> Manager {
    Manager { platform: Platform::current(), program: path(&request["manager"]), account: request["account"].as_u64().map(|id| id as u32), env: None }
}

fn schedule(request: &Value) -> Value {
    let install = path(&request["install_record"]);
    let argv = recorded(&install).map(|argv| argv.into_iter().map(DataValue::text).collect());
    json!({
        "placed": was_placed(&install),
        "placed_since": placed_since(&install),
        "recorded": argv.map_or(Value::Null, |argv| written(&DataValue::list(argv))),
        "verdict": verdict(&path(&request["item"]), &install, &words(&request["own_program"])).as_str(),
    })
}

fn settled_and_open(request: &Value) -> Value {
    let kept = settled(&load(&path(&request["record"])), load_acknowledgement(&path(&request["acknowledgement"])).as_ref());
    let now = request["now"].as_f64().unwrap_or_default();
    let since = request["placed_since"].as_f64();
    let open: Vec<&str> = still_open(&kept, now, request["placed"] == true, since).into_iter().map(kind).collect();
    json!({ "settled": written(&kept), "open": open, "stale": stale(&kept, now, since) })
}

fn self_check(request: &Value) -> Value {
    let runner = TableRunner { answers: &request["answers"], asked: RefCell::new(Vec::new()) };
    let now = request["now"].as_f64().unwrap_or_default();
    let clock = move || now;
    let sources = WatchOnThisMachine {
        install_record: path(&request["install_record"]),
        schedule_item: path(&request["item"]),
        own_program: words(&request["own_program"]),
        manager: Some(manager(request)),
        runner: &runner,
        watch_record: path(&request["record"]),
        acknowledgement: path(&request["acknowledgement"]),
        clock: &clock,
    };
    match check_self_check(&sources) {
        Ok(issues) => json!({ "issues": to_string(&issues, Style::LINE).expect("the issues are JSON") }),
        Err(stopped) => json!({ "raised": stopped.kind }),
    }
}

fn answer(request: &Value) -> Value {
    match request["ask"].as_str().unwrap_or_default() {
        "load" => json!({ "record": written(&load(&path(&request["path"]))) }),
        "acknowledgement" => match load_acknowledgement(&path(&request["path"])) {
            Some(counted) => json!([counted.epoch, counted.returns, counted.not_stopped.as_ref().map_or(Value::Null, written)]),
            None => Value::Null,
        },
        "settled" => settled_and_open(request),
        "schedule" => schedule(request),
        "item_text" => {
            let argv = words(&request["argv"]);
            json!([Platform::Systemd, Platform::WindowsScheduler, Platform::Launchd].map(|platform| item_text(platform, &argv)))
        }
        "running" => {
            let runner = TableRunner { answers: &request["answers"], asked: RefCell::new(Vec::new()) };
            let running = is_running(Some(&manager(request)), &runner);
            json!({ "running": running, "asked": runner.asked.into_inner() })
        }
        "self_check" => self_check(request),
        "paths" => {
            let variables: BTreeMap<String, String> =
                request["env"].as_object().into_iter().flatten().map(|(name, value)| (name.clone(), text(value))).collect();
            let env = Environment::from_variables(variables);
            let stores = Stores::new(&env);
            let shown = |path: &Path| path.display().to_string();
            let shared = shared_folder_with_home(&env, path(&request["account_home"]));
            json!([shown(&record_path(&shared)), shown(&acknowledgement_path(&shared)), shown(&stores.watch_install()), shown(&stores.watch_schedule())])
        }
        other => json!({ "unknown_question": other }),
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.expect("a request line")).expect("a JSON request");
        println!("{}", answer(&request));
    }
}
