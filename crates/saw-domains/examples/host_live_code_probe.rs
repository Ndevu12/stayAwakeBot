//! Answer questions about which running processes hold code with no file behind it, given as JSON
//! lines: the processes a finder picks over one or more looks and those it could not grade, and the
//! finding the audit makes of them. Used to compare with `main`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead};

use saw_domains::host::live_code::erlang_port::port_programs_from_text;
use saw_domains::host::live_code::{LiveCodeFindings, LiveCodeFinder};
use saw_domains::host::live_processes::check_live_processes;
use saw_domains::host::outcome::CheckStopped;
use saw_platform::processes::program_gone::program_is_gone;
use saw_platform::processes::{Identity, Process, Snapshot};
use saw_utils::json::writing::{Style, to_string};
use serde_json::{Value, json};

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_string()
}

fn identity_from(value: &Value) -> Option<Identity> {
    value.as_object()?;
    Some(Identity {
        pid: value["pid"].as_u64().unwrap_or_default() as u32,
        ppid: value["ppid"].as_u64().unwrap_or_default() as u32,
        uid: value["uid"].as_i64().unwrap_or_default(),
        start_time: value["start_time"].as_i64().unwrap_or_default(),
        zombie: value["zombie"].as_bool().unwrap_or(false),
        held_uids: Vec::new(),
    })
}

fn snapshot_from(value: &Value) -> Snapshot {
    let processes = value["processes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|item| Process {
            pid: item["pid"].as_u64().unwrap_or_default() as u32,
            argv: item["argv"].as_array().into_iter().flatten().map(text).collect(),
            argv_unreadable: item["argv_unreadable"].as_bool().unwrap_or(false),
            identity: identity_from(&item["identity"]),
        })
        .collect();
    Snapshot { processes, unreadable: value["unreadable"].as_u64().unwrap_or_default() as usize, supported: value["supported"].as_bool().unwrap_or(true) }
}

fn found_json(findings: &Result<LiveCodeFindings, CheckStopped>) -> Value {
    match findings {
        Ok(findings) => json!({
            "found": findings.found.iter().map(|live| json!([live.process.pid, live.code, live.reason, live.confirmed, live.short_name])).collect::<Vec<_>>(),
            "not_graded": findings.not_graded.iter().map(|ungraded| json!([ungraded.process.pid, ungraded.stopped.kind, ungraded.stopped.message])).collect::<Vec<_>>(),
        }),
        Err(stopped) => json!({"stopped": [stopped.kind, stopped.message]}),
    }
}

/// Build a finder. Takes the pids whose program is gone and the short names by pid, or null to ask
/// this system. Returns it.
fn finder_for(gone: &Value, names: &Value) -> LiveCodeFinder {
    let shipped = LiveCodeFinder::for_this_host().expect("the shipped signatures load");
    let shipped = match gone.as_array() {
        None => shipped,
        Some(pids) => {
            let gone: BTreeSet<u32> = pids.iter().filter_map(Value::as_u64).map(|pid| pid as u32).collect();
            shipped.with_program_is_gone(Box::new(move |pid| gone.contains(&pid)))
        }
    };
    match names.as_object() {
        None => shipped,
        Some(names) => {
            let names: BTreeMap<u32, String> = names.iter().filter_map(|(pid, name)| Some((pid.parse().ok()?, text(name)))).collect();
            shipped.with_short_name(Box::new(move |pid| names.get(&pid).cloned()))
        }
    }
}

fn answer(request: &Value) -> Value {
    match request["ask"].as_str().unwrap_or_default() {
        "find" => {
            let snapshot = snapshot_from(&request["snapshot"]);
            let mut finder = finder_for(&request["gone"], &request["names"]);
            let looks = request["looks"].as_u64().unwrap_or(1).max(1);
            let found: Vec<Value> = (0..looks).map(|_| found_json(&finder.find(&snapshot))).collect();
            let issues = match check_live_processes(&snapshot, |snapshot| finder_for(&request["gone"], &request["names"]).find(snapshot)) {
                Ok(issues) => Value::String(to_string(&issues, Style::LINE).expect("the issues are JSON")),
                Err(stopped) => json!({"stopped": [stopped.kind, stopped.message]}),
            };
            json!({"found": found, "issues": issues})
        }
        "port_programs" => match port_programs_from_text(&text(&request["text"])) {
            Ok(programs) => json!({
                "port_argvs": programs.port_argvs,
                "spawn_argvs": programs.spawn_argvs,
                "helpers": programs.helpers,
                "vms": programs.vms,
            }),
            Err(why) => json!({"error": why}),
        },
        "gone" => json!(program_is_gone(request["pid"].as_u64().unwrap_or_default() as u32)),
        _ => Value::Null,
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.expect("a line")).expect("a JSON request");
        println!("{}", answer(&request));
    }
}
