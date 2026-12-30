//! Answer questions about the autorun baseline and grading, given as JSON lines. Used to compare
//! with `main`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::io::{self, BufRead};
use std::path::{Path, PathBuf};

use saw_domains::host::autorun::baseline::{load_baseline, next_state, novelty, BaselineStore};
use saw_domains::host::autorun::entry::{AutorunEntry, DirectoryListing};
use saw_domains::host::autorun::grade::{
    content_signal, correlate, grade, runs_as_shell_text, shebang_program, shell_code_args, shell_command_lines, spawned_shell_lines,
    AttributionFacts, ContentJudges, SawHookScripts,
};
use saw_domains::host::document::as_document;
use saw_domains::host::outcome::{CheckOutcome, CheckState};
use saw_platform::files::LocalDisk;
use saw_utils::json::writing::{to_string, Style};
use saw_utils::encodings::surrogate_text::SurrogateText;
use serde_json::{json, Value};

struct Attribution {
    attributed: bool,
    signed: Option<bool>,
    exec_class: String,
}

impl AttributionFacts for Attribution {
    fn attributed(&self) -> bool {
        self.attributed
    }
    fn signed(&self) -> Option<bool> {
        self.signed
    }
    fn exec_class(&self) -> &str {
        &self.exec_class
    }
}

struct Hooks {
    claims_ours: bool,
    in_managed_dir: bool,
}

impl SawHookScripts for Hooks {
    fn is_pristine(&self, _script: &str) -> bool {
        false
    }
    fn claims_ours(&self, _script: &str) -> bool {
        self.claims_ours
    }
    fn in_managed_dir(&self, _path: &Path) -> bool {
        self.in_managed_dir
    }
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_string()
}

fn texts(value: &Value) -> Vec<String> {
    value.as_array().map(|items| items.iter().map(text).collect()).unwrap_or_default()
}

/// Read a text that may hold lone surrogates: a JSON string, or `{"points": [...]}` for text the
/// JSON reader cannot hold.
fn surrogate_text(value: &Value) -> SurrogateText {
    match value["points"].as_array() {
        Some(points) => SurrogateText::from_code_points(points.iter().filter_map(Value::as_u64).filter_map(|point| u32::try_from(point).ok()).collect()),
        None => SurrogateText::from(text(value)),
    }
}

fn entry_from(value: &Value) -> AutorunEntry {
    AutorunEntry {
        location: text(&value["location"]),
        path: PathBuf::from(text(&value["path"])),
        argv: texts(&value["argv"]),
        body: text(&value["body"]),
        shell_lines: texts(&value["shell_lines"]),
        argv_is_exact: value["argv_is_exact"].as_bool().unwrap_or(true),
        persistence: value["persistence"].as_array().map(|items| items.iter().map(surrogate_text).collect()).unwrap_or_default(),
        script: text(&value["script"]),
        shared: text(&value["shared"]),
        notes: text(&value["notes"]),
    }
}

fn attribution_from(value: &Value) -> Attribution {
    Attribution { attributed: value["attributed"].as_bool().unwrap_or(false), signed: value["signed"].as_bool(), exec_class: text(&value["exec_class"]) }
}

fn key_text(key: &SurrogateText) -> String {
    key.with_surrogates_replaced()
}

fn store_from(request: &Value) -> BaselineStore {
    BaselineStore { path: PathBuf::from(text(&request["path"])), ephemeral: false }
}

fn listing_from(value: &Value) -> DirectoryListing {
    let mut listing = BTreeMap::new();
    for (folder, names) in value.as_object().into_iter().flatten() {
        let held: BTreeSet<OsString> = texts(names).into_iter().map(OsString::from).collect();
        listing.insert(PathBuf::from(folder), held);
    }
    listing
}

fn graded(request: &Value) -> Value {
    let entry = entry_from(&request["entry"]);
    let attribution = attribution_from(&request["attribution"]);
    let hooks = Hooks { claims_ours: request["claims_ours"].as_bool().unwrap_or(false), in_managed_dir: request["in_managed_dir"].as_bool().unwrap_or(false) };
    let shapes = texts(&request["windows_shapes"]);
    let windows_shapes = move |_: &AutorunEntry| Ok(shapes.clone());
    let disk = LocalDisk::new(PathBuf::from(text(&request["home"])));
    let judges = ContentJudges { saw_hooks: &hooks, windows_shapes: &windows_shapes, disk: &disk };
    let signal = match content_signal(&entry, request["read_referenced"].as_bool().unwrap_or(false), &judges) {
        Ok(signal) => signal,
        Err(error) => return json!({"error": error.to_string()}),
    };
    let novel = novelty(std::slice::from_ref(&entry), &load_baseline(&store_from(request)));
    let found = novel.get(&entry.key()).copied().unwrap_or(saw_domains::host::autorun::baseline::Novelty::Known);
    let issue = grade(&entry, &attribution, found, &signal, request["correlated"].as_bool().unwrap_or(false));
    if request["ask"] == "grade_document" {
        let outcome = CheckOutcome { label: "autorun".to_string(), state: CheckState::Found, issues: issue.into_iter().collect(), reason: None };
        return json!(to_string(&as_document(&[outcome], &[]), Style::INDENTED).expect("the document is JSON"));
    }
    json!({"hit": signal.hit, "reasons": signal.reasons, "novel": found.name(), "issue": issue})
}

fn answer(request: &Value) -> Value {
    let lines = |result: Result<Vec<String>, saw_utils::patterns::PatternError>| match result {
        Ok(lines) => json!(lines),
        Err(error) => json!({"error": error.to_string()}),
    };
    match request["ask"].as_str().unwrap_or_default() {
        "shell_command_lines" => lines(shell_command_lines(&text(&request["text"]))),
        "spawned_shell_lines" => lines(spawned_shell_lines(&text(&request["text"]))),
        "shell_code_args" => json!(shell_code_args(&texts(&request["argv"]))),
        "shebang_program" => json!(shebang_program(&text(&request["text"]))),
        "runs_as_shell_text" => json!(runs_as_shell_text(&text(&request["text"]))),
        "grade" | "grade_document" => graded(request),
        "correlate" => {
            let entries: Vec<AutorunEntry> = request["entries"].as_array().into_iter().flatten().map(entry_from).collect();
            let attributed: HashMap<SurrogateText, bool> = request["attributed"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(key, flag)| (SurrogateText::from(key.as_str()), flag.as_bool().unwrap_or(false)))
                .collect();
            let disk = LocalDisk::new(PathBuf::from(text(&request["home"])));
            let mut keys: Vec<String> = correlate(&entries, &attributed, &disk).iter().map(key_text).collect();
            keys.sort();
            json!(keys)
        }
        "load" => {
            let base = load_baseline(&store_from(request));
            let entries: Vec<Value> =
                base.entries.iter().map(|(key, seen)| json!([key_text(key), key_text(&seen.digest), seen.location, seen.observed])).collect();
            let removed: Vec<Value> = base.removed.iter().map(|(key, when)| json!([key_text(key), key_text(when)])).collect();
            json!({"status": base.status.name(), "entries": entries, "removed": removed})
        }
        "next_state" => {
            let entries: Vec<AutorunEntry> = request["entries"].as_array().into_iter().flatten().map(entry_from).collect();
            let base = load_baseline(&store_from(request));
            let state = next_state(&entries, &base, &listing_from(&request["listing"]), &text(&request["now"]));
            let kept: Vec<Value> =
                state.entries.iter().map(|(key, seen)| json!([key_text(key), key_text(&seen.digest), seen.location, seen.observed])).collect();
            let removed: Vec<Value> = state.removed.iter().map(|(key, when)| json!([key_text(key), key_text(when)])).collect();
            json!({"entries": kept, "removed": removed, "dropped": state.dropped})
        }
        other => json!({"error": format!("unknown question {other}")}),
    }
}

fn main() {
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let request: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
        println!("{}", answer(&request));
    }
}
