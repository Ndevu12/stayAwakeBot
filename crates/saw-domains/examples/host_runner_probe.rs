//! Answer questions about the runner check and the `saw watch` self-check, given as JSON lines. Used
//! to compare with `main`.

use std::io::{self, BufRead};
use std::path::PathBuf;

use saw_domains::host::document::as_document;
use saw_domains::host::outcome::{run_probe, CheckStopped};
use saw_domains::host::runner::{
    check_runner_persistence, label_shaped, launchctl_fields, read_listing, runner_dir_candidates, runner_services,
    service_listings, services_predicate, systemctl_fields, user_runner_dirs,
};
use saw_domains::host::watching::{check_self_check, OpenMatter, ScheduleState, WatchSources};
use saw_utils::json::writing::{to_string, Style};
use serde::Serialize;
use serde_json::{json, Value};

/// Write a value in main's `json.dumps` layout. Takes the value. Returns a JSON string holding the text.
fn written(value: &impl Serialize) -> Value {
    Value::String(to_string(value, Style::LINE).expect("the value is JSON"))
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_string()
}

fn texts(value: &Value) -> Vec<String> {
    value.as_array().map(|items| items.iter().map(text).collect()).unwrap_or_default()
}

/// Read a path from its text, or from the hex of its bytes on Unix.
fn path_from(value: &Value) -> PathBuf {
    #[cfg(unix)]
    if let Some(hex) = value["hex"].as_str() {
        use std::os::unix::ffi::OsStringExt;
        let bytes = (0..hex.len()).step_by(2).filter_map(|at| u8::from_str_radix(hex.get(at..at + 2)?, 16).ok()).collect();
        return PathBuf::from(std::ffi::OsString::from_vec(bytes));
    }
    PathBuf::from(text(value))
}

/// Write each path in the hex of its bytes on Unix, else in its text.
fn shown(paths: &[PathBuf]) -> Vec<Value> {
    paths
        .iter()
        .map(|path| {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt;
                json!({ "hex": path.as_os_str().as_bytes().iter().map(|byte| format!("{byte:02x}")).collect::<String>() })
            }
            #[cfg(not(unix))]
            json!(path.display().to_string())
        })
        .collect()
}

/// The answers the self-check's sources give, and the one step that fails, if any.
struct Answers<'a> {
    request: &'a Value,
}

impl Answers<'_> {
    fn step<T>(&self, name: &str, answer: impl FnOnce(&Value) -> T) -> Result<T, CheckStopped> {
        let raises = &self.request["raises"];
        if raises["at"] == name {
            return Err(CheckStopped { kind: text(&raises["kind"]), message: text(&raises["message"]) });
        }
        Ok(answer(&self.request[name]))
    }
}

impl WatchSources for Answers<'_> {
    fn supported(&self) -> Result<bool, CheckStopped> {
        self.step("supported", |value| value == true)
    }
    fn placed(&self) -> Result<bool, CheckStopped> {
        self.step("placed", |value| value == true)
    }
    fn verdict(&self) -> Result<ScheduleState, CheckStopped> {
        self.step("verdict", |value| match value.as_str() {
            Some("pristine") => ScheduleState::Pristine,
            Some("altered") => ScheduleState::Altered,
            Some("absent") => ScheduleState::Absent,
            _ => ScheduleState::Unreadable,
        })
    }
    fn running(&self) -> Result<bool, CheckStopped> {
        self.step("running", |value| value == true)
    }
    fn open_matters(&self, _held: bool) -> Result<Vec<OpenMatter>, CheckStopped> {
        self.step("open", |value| {
            texts(value)
                .iter()
                .map(|kind| match kind.as_str() {
                    "came-back" => OpenMatter::CameBack,
                    "not-stopped" => OpenMatter::NotStopped,
                    "not-checking" => OpenMatter::NotChecking,
                    _ => OpenMatter::NotShown,
                })
                .collect()
        })
    }
}

fn answer(request: &Value) -> Value {
    let outputs = &request["outputs"];
    let read = |argv: &[String]| outputs[argv.join(" ")].as_str().map(str::to_string);
    match request["ask"].as_str().unwrap_or_default() {
        "candidates" => {
            let home = path_from(&request["home"]);
            json!([shown(&runner_dir_candidates(&home)), shown(&user_runner_dirs(&home))])
        }
        "check" => {
            let candidates: Vec<PathBuf> = request["candidates"].as_array().map(|items| items.iter().map(path_from).collect()).unwrap_or_default();
            let issues = check_runner_persistence(&candidates, &read);
            let outcome = run_probe("runner", || Ok(issues.clone()), None, true);
            let document = to_string(&as_document(&[outcome], &[]), Style::INDENTED).expect("the document is JSON");
            json!([written(&issues), services_predicate(&read), runner_services(&read), document])
        }
        "fields" => {
            let output = text(&request["output"]);
            json!([launchctl_fields(&output), systemctl_fields(&output)])
        }
        "label_shaped" => json!(texts(&request["fields"]).iter().map(|field| label_shaped(field)).collect::<Vec<_>>()),
        "listings" => json!(service_listings().iter().map(|listing| json!([listing.name, listing.argv])).collect::<Vec<_>>()),
        "read_listing" => json!(read_listing(&texts(&request["argv"]))),
        "self_check" => match check_self_check(&Answers { request }) {
            Ok(issues) => json!({ "issues": written(&issues) }),
            Err(stopped) => json!({ "raised": stopped.kind }),
        },
        other => json!({ "unknown_question": other }),
    }
}

fn main() {
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let line = line.expect("a request line");
        let request: Value = serde_json::from_str(&line).expect("a JSON request");
        println!("{}", serde_json::to_string(&answer(&request)).expect("an answer"));
    }
}
