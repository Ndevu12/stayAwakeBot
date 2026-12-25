//! Tests for `saw mcp`'s tool calls: each names the verdict of the document the command printed,
//! the document and the release, and an unchanged folder and the audit keep their first answer.

use std::cell::{Cell, RefCell};
use std::fs;
use std::io::Write;

use serde_json::Value;

use saw_cli::arguments::Parsed;
use saw_cli::mcp::{serve, McpRun};
use saw_platform::sandbox::Isolated;

/// What a call's result held: its texts and whether it is an error.
fn called(reply: &str) -> (Vec<String>, bool) {
    let reply: Value = serde_json::from_str(reply).unwrap();
    let result = &reply["result"];
    let texts = result["content"].as_array().unwrap().iter().map(|part| part["text"].as_str().unwrap().to_string()).collect();
    (texts, result["isError"].as_bool().unwrap())
}

fn call(tool: &str, arguments: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{tool}","arguments":{arguments}}}}}"#)
}

/// Send calls to `saw mcp`, its scan and audit printing what each test gives, counting their runs.
fn answers(isolated: &Isolated, printed: &RefCell<String>, runs: &Cell<u32>, calls: &[String]) -> Vec<(Vec<String>, bool)> {
    let command = |parsed: &Parsed, out: &mut dyn Write| {
        assert!(parsed.flag("json") && parsed.flag("no_stream"));
        runs.set(runs.get() + 1);
        let text = printed.borrow().clone();
        if text == "panic" {
            panic!("the command stopped");
        }
        out.write_all(text.as_bytes()).unwrap();
        0
    };
    let needs = McpRun { scan: &command, audit: &command, govern: &|_: &[std::ffi::OsString]| Vec::new(), environment: isolated.sandbox().env(), release: "1.2.3" };
    let input: String = calls.iter().map(|line| format!("{line}\n")).collect();
    let mut output = Vec::new();
    serve(&needs, &mut input.as_bytes(), &mut output).unwrap();
    String::from_utf8(output).unwrap().lines().map(called).collect()
}

fn folder(isolated: &Isolated) -> String {
    let folder = isolated.folder("home/project").unwrap();
    fs::write(folder.join("index.js"), "console.log(1);\n").unwrap();
    folder.display().to_string()
}

#[test]
fn a_scan_names_its_verdict_the_document_with_its_keys_in_order_and_the_release() {
    let isolated = Isolated::new("mcp-verdict").unwrap();
    let printed = RefCell::new(r#"{"schema_version":1,"zeta":"é","any_infected":true,"any_suspicious":true}"#.to_string());
    let path = folder(&isolated);
    let replies = answers(&isolated, &printed, &Cell::new(0), &[call("saw_scan_folder", &format!(r#"{{"path":"{path}"}}"#))]);
    let document = r#"{"any_infected":true,"any_suspicious":true,"schema_version":1,"zeta":"é"}"#;
    assert_eq!(replies, vec![(vec!["infected".to_string(), document.to_string(), "saw 1.2.3".to_string()], false)]);
}

#[test]
fn each_verdict_is_named_from_the_flags_a_scan_document_sets() {
    let isolated = Isolated::new("mcp-verdicts").unwrap();
    for (flags, verdict, is_error) in [(r#""any_error":true,"any_infected":true"#, "not verified", false), (r#""any_suspicious":1"#, "suspicious", false), (r#""any_residue":true"#, "residue", false), (r#""any_infected":false"#, "clean", false)] {
        let printed = RefCell::new(format!(r#"{{"schema_version":1,{flags}}}"#));
        let replies = answers(&isolated, &printed, &Cell::new(0), &[call("saw_scan_files", r#"{"paths":["no-such-file"]}"#)]);
        assert_eq!(replies[0].0[0], verdict, "{flags}");
        assert_eq!(replies[0].1, is_error, "{flags}");
    }
}

#[test]
fn a_command_that_prints_no_document_or_stops_is_not_verified() {
    let isolated = Isolated::new("mcp-unverified").unwrap();
    for printed in ["", "not json", r#"{"any_infected":false}"#, "[1]", "panic"] {
        let replies = answers(&isolated, &RefCell::new(printed.into()), &Cell::new(0), &[call("saw_verdict", r#"{"path":"no-such-file"}"#)]);
        assert_eq!(replies, vec![(vec!["not verified".to_string(), "saw 1.2.3".to_string()], true)], "{printed}");
    }
}

#[test]
fn a_document_that_cannot_be_carried_names_no_release() {
    let isolated = Isolated::new("mcp-uncarried").unwrap();
    let printed = RefCell::new(r#"{"schema_version":1,"name":"\udc80"}"#.to_string());
    let replies = answers(&isolated, &printed, &Cell::new(0), &[call("saw_scan_folder", r#"{"path":"x"}"#)]);
    assert_eq!(replies, vec![(vec!["not verified".to_string()], true)]);
}

#[test]
fn an_unchanged_folder_keeps_its_answer_and_a_changed_one_is_scanned_again() {
    let isolated = Isolated::new("mcp-remembered").unwrap();
    let path = folder(&isolated);
    let printed = RefCell::new(r#"{"schema_version":1}"#.to_string());
    let runs = Cell::new(0);
    let asked = call("saw_scan_folder", &format!(r#"{{"path":"{path}"}}"#));
    let replies = answers(&isolated, &printed, &runs, &[asked.clone(), call("saw_verdict", &format!(r#"{{"path":"{path}"}}"#))]);
    assert_eq!(runs.get(), 1);
    assert_eq!(replies[0].0[0], "clean");
    assert_eq!(replies[0], replies[1]);
    fs::write(isolated.root().join("home/project/new.js"), "1;\n").unwrap();
    answers(&isolated, &printed, &runs, &[asked]);
    assert_eq!(runs.get(), 2);
}

#[test]
fn a_not_verified_scan_is_asked_again() {
    let isolated = Isolated::new("mcp-not-remembered").unwrap();
    let path = folder(&isolated);
    let runs = Cell::new(0);
    let asked = call("saw_scan_folder", &format!(r#"{{"path":"{path}"}}"#));
    answers(&isolated, &RefCell::new(String::new()), &runs, &[asked.clone(), asked]);
    assert_eq!(runs.get(), 2);
}

#[test]
fn the_audit_keeps_its_first_answer_until_asked_again() {
    let isolated = Isolated::new("mcp-audit").unwrap();
    let printed = RefCell::new(r#"{"schema_version":1,"rotation":{"verdict":"safe-once-confirmed"}}"#.to_string());
    let runs = Cell::new(0);
    let replies = answers(&isolated, &printed, &runs, &[call("saw_audit_summary", "{}"), call("saw_audit_summary", "null"), call("saw_audit_summary", r#"{"again":true}"#)]);
    assert_eq!(runs.get(), 2);
    assert_eq!(replies[0].0, vec!["safe-once-confirmed".to_string(), r#"{"rotation":{"verdict":"safe-once-confirmed"},"schema_version":1}"#.to_string(), "saw 1.2.3".to_string()]);
    let unknown = answers(&isolated, &RefCell::new(r#"{"schema_version":1,"rotation":{"verdict":"fine"}}"#.into()), &runs, &[call("saw_audit_summary", "{}")]);
    assert_eq!((unknown[0].0[0].as_str(), unknown[0].1), ("not verified", false));
}
