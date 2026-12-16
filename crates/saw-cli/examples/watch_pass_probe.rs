//! Answers JSON requests, one per line: makes one `saw watch` pass over a run of stand-in process
//! tables under a request's environment, and prints what it said and every call it made.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::{self, BufRead};

use saw_act::live_code_stop::ProcessControl;
use saw_cli::commands::watch::pass::{watch_once, PassNeeds};
use saw_domains::host::live_code::LiveCodeFinder;
use saw_engine::policy::packaged_signatures;
use saw_domains::host::seen_running::seen_running_path;
use saw_platform::env::Environment;
use saw_platform::processes::stopping::Outcome;
use saw_platform::processes::{Identity, Look, Process, Snapshot};
use saw_utils::json::writing::{to_string, Style};
use saw_utils::local_time::Now;
use serde_json::{json, Value};

fn identity_from(value: &Value) -> Option<Identity> {
    value.as_object()?;
    Some(Identity {
        pid: value["pid"].as_u64().unwrap_or_default() as u32,
        ppid: value["ppid"].as_u64().unwrap_or_default() as u32,
        uid: value["uid"].as_i64().unwrap_or_default(),
        start_time: value["start_time"].as_i64().unwrap_or_default(),
        zombie: value["zombie"].as_bool().unwrap_or(false),
        held_uids: Vec::new(), hold: Default::default(),
    })
}

fn snapshot_from(value: &Value) -> Snapshot {
    let processes = value["processes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|item| Process {
            pid: item["pid"].as_u64().unwrap_or_default() as u32,
            argv: item["argv"].as_array().into_iter().flatten().map(|arg| arg.as_str().unwrap_or_default().to_string()).collect(),
            argv_unreadable: item["argv_unreadable"].as_bool().unwrap_or(false),
            identity: identity_from(&item["identity"]),
        })
        .collect();
    Snapshot { processes, unreadable: value["unreadable"].as_u64().unwrap_or_default() as usize, supported: value["supported"].as_bool().unwrap_or(true) }
}

/// A stand-in control that answers each freeze and read-back from the request and notes each call.
struct StandIn {
    freezes: BTreeMap<u32, Outcome>,
    ended: BTreeMap<u32, bool>,
    calls: RefCell<Vec<Value>>,
}

impl ProcessControl for StandIn {
    fn freeze(&self, process: &Identity) -> Outcome {
        self.calls.borrow_mut().push(json!(["freeze", process.pid]));
        self.freezes.get(&process.pid).copied().unwrap_or(Outcome::Signalled)
    }

    fn end(&self, process: &Identity) -> Outcome {
        self.calls.borrow_mut().push(json!(["end", process.pid]));
        Outcome::Signalled
    }

    fn has_ended(&self, process: &Identity) -> bool {
        self.calls.borrow_mut().push(json!(["has_ended", process.pid]));
        self.ended.get(&process.pid).copied().unwrap_or(true)
    }
}

fn outcome_named(name: &str) -> Outcome {
    match name {
        "needs-privilege" => Outcome::NeedsPrivilege,
        "refused" => Outcome::Refused,
        "already-gone" => Outcome::AlreadyGone,
        "recycled" => Outcome::Recycled,
        _ => Outcome::Signalled,
    }
}

fn pids_keyed<T>(value: &Value, read: impl Fn(&Value) -> T) -> BTreeMap<u32, T> {
    value.as_object().into_iter().flatten().filter_map(|(pid, item)| Some((pid.parse().ok()?, read(item)))).collect()
}

fn answer(request: &Value) -> Value {
    let variables: BTreeMap<OsString, OsString> =
        request["env"].as_object().into_iter().flatten().map(|(key, value)| (key.into(), value.as_str().unwrap_or_default().into())).collect();
    let env = Environment::from_os_variables(variables);
    let tables: Vec<Look> = request["tables"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|table| Look { snapshot: snapshot_from(table), unread: table["unread_entries"].as_u64().unwrap_or_default() as usize, hidden: table["hidden"].as_bool().unwrap_or(false) })
        .collect();
    let looks = RefCell::new(0usize);
    let mut look = |_keep: &mut dyn FnMut(&Process) -> bool| {
        let mut taken = looks.borrow_mut();
        let empty = Look { snapshot: Snapshot { processes: Vec::new(), unreadable: 0, supported: true }, unread: 0, hidden: false };
        let table = tables.get(*taken).or(tables.last()).cloned().unwrap_or(empty);
        *taken += 1;
        table
    };
    let gone: BTreeSet<u32> = request["gone"].as_array().into_iter().flatten().filter_map(Value::as_u64).map(|pid| pid as u32).collect();
    let mut finder = LiveCodeFinder::for_this_host(&packaged_signatures().expect("the shipped signatures load"))
        .with_program_is_gone(Box::new(move |pid| gone.contains(&pid)))
        .with_short_name(Box::new(|_| None));
    let control = StandIn {
        freezes: pids_keyed(&request["freeze"], |name| outcome_named(name.as_str().unwrap_or_default())),
        ended: pids_keyed(&request["ended"], |ended| ended.as_bool().unwrap_or(true)),
        calls: RefCell::new(Vec::new()),
    };
    let mut look_at_this_machine = saw_platform::processes::look_holding;
    let live = request["live"].as_bool().unwrap_or(false);
    let needs = PassNeeds {
        look: if live { &mut look_at_this_machine } else { &mut look },
        finder: &mut finder,
        control: &control,
        protected: request["protected"].as_array().into_iter().flatten().filter_map(Value::as_u64).map(|pid| pid as u32).collect(),
        own_account: request["own_account"].as_i64(),
        record_path: seen_running_path(&env),
        capture_folder: env.xdg_state_home().join("saw").join("captured"),
        now: Now { utc_microseconds: i128::from(request["now"].as_i64().unwrap_or_default()), local_offset_seconds: 0 },
    };
    let (status, lines) = watch_once(needs);
    let looked = *looks.borrow();
    json!({"status": status, "lines": lines, "calls": control.calls.into_inner(), "looks": looked})
}

fn main() {
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let request: Value = serde_json::from_str(&line).expect("a JSON request");
        println!("{}", to_string(&answer(&request), Style::COMPACT).expect("the answer is JSON"));
    }
}
