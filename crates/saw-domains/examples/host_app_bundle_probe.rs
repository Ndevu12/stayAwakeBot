//! Answer questions about the application-bundle check, given as JSON lines. Used to compare with
//! `main`.

use std::io::{self, BufRead};
use std::path::PathBuf;

use saw_domains::host::app_bundle::check_app_bundles;
use saw_domains::host::app_bundle::findings::named;
use saw_domains::host::app_bundle::marker_scan::{from_verdict, FolderVerdict, MarkerScan};
use saw_domains::host::app_bundle::module_tail::{appended_line, tail_lines, ModuleTail};
use saw_domains::host::app_bundle::roots::{app_bundle_js_roots, BundleBases};
use saw_domains::host::document::as_document;
use saw_domains::host::models::HygieneIssue;
use saw_domains::host::outcome::{CheckOutcome, CheckState, CheckStopped};
use saw_utils::json::writing::{to_string, Style};
use serde_json::{json, Value};

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_string()
}

fn paths(value: &Value) -> Vec<PathBuf> {
    value.as_array().map(|items| items.iter().map(|item| PathBuf::from(text(item))).collect()).unwrap_or_default()
}

fn texts(value: &Value) -> Vec<String> {
    value.as_array().map(|items| items.iter().map(text).collect()).unwrap_or_default()
}

fn bases_from(value: &Value) -> BundleBases {
    let packaged = value["packaged"].as_array().map(|items| items.iter().map(|item| (PathBuf::from(text(&item[0])), texts(&item[1]))).collect());
    BundleBases { bundles: paths(&value["bundles"]), packaged: packaged.unwrap_or_default(), data: paths(&value["data"]), npm_clients: Vec::new(), extensions: Vec::new() }
}

fn verdict_from(value: &Value) -> FolderVerdict {
    FolderVerdict {
        files: 0,
        markers: texts(&value["markers"]),
        scanned_clean: value["scanned_clean"].as_bool().unwrap_or(false),
        too_large: value["too_large"].as_bool().unwrap_or(false),
        partial: value["partial"].as_bool().unwrap_or(false),
        error: value["error"].as_str().map(str::to_string),
        unread: texts(&value["unread"]),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn checked(request: &Value) -> Vec<HygieneIssue> {
    let bases = bases_from(&request["bases"]);
    let scan = &request["scan"];
    let scanner = |_: &std::path::Path| -> Result<FolderVerdict, CheckStopped> {
        match scan["raises"].as_array() {
            Some(raised) => Err(CheckStopped { kind: text(&raised[0]), message: text(&raised[1]) }),
            None => Ok(verdict_from(scan)),
        }
    };
    if scan.is_null() { check_app_bundles(&bases, None) } else { check_app_bundles(&bases, Some(&scanner)) }
}

/// Write the audit document of one found outcome holding the issues, as main's `json.dumps` with an
/// indent of two writes it. Takes the issues. Returns the text.
fn document(issues: Vec<HygieneIssue>) -> Value {
    let outcome = CheckOutcome { label: "application bundles".to_string(), state: CheckState::Found, issues, reason: None };
    Value::String(to_string(&as_document(&[outcome], &[]), Style::INDENTED).expect("the document is JSON"))
}

fn answer(request: &Value) -> Value {
    match request["ask"].as_str().unwrap_or_default() {
        "check" => Value::String(to_string(&checked(request), Style::LINE).expect("the findings are JSON")),
        "document" => document(checked(request)),
        "roots" => {
            let mut unlistable = Vec::new();
            let roots = app_bundle_js_roots(&bases_from(&request["bases"]), &mut unlistable);
            let roots: Vec<Value> = roots.iter().map(|root| json!([root.path.display().to_string(), root.max_depth, root.is_a_bundle])).collect();
            json!([roots, unlistable.iter().map(|path| path.display().to_string()).collect::<Vec<_>>()])
        }
        "tail" => match tail_lines(&PathBuf::from(text(&request["path"]))) {
            ModuleTail::Read(lines) => json!(["read", lines.iter().map(|line| hex(line)).collect::<Vec<_>>(), appended_line(&lines)]),
            ModuleTail::TooFarBack => json!(["too-far-back", [], null]),
            ModuleTail::Unreadable => json!(["unreadable", [], null]),
        },
        "named" => json!(named(&paths(&request["paths"]))),
        "verdict" => {
            let scan: MarkerScan = from_verdict(&verdict_from(&request["verdict"]));
            json!([scan.markers, scan.stopped_by, scan.asked, scan.blocked(), scan.ran()])
        }
        other => json!({ "unknown ask": other }),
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
