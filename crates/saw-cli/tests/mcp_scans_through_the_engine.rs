//! Tests for `saw mcp` scanning through the engine: a clean folder gets the document `saw scan
//! --json` prints, and a path with nothing to scan is not verified.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use serde_json::Value;

use saw_cli::arguments::Parsed;
use saw_cli::commands::scan::{self, signed_out, ScanRun};
use saw_cli::mcp::{serve, McpRun};
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::programs::auditors::AuditorPrograms;
use saw_platform::programs::pager::Pager;
use saw_platform::sandbox::Isolated;
use saw_utils::local_time::Now;

/// 2026-12-15T12:00:00Z.
const NOW: Now = Now { utc_microseconds: 1_797_336_000_000_000, local_offset_seconds: 0 };

struct NoneInstalled;

impl AuditorPrograms for NoneInstalled {
    fn installed(&self, _name: &str) -> bool {
        false
    }

    fn inside(&self, _name: &str, _folder: &Path) -> bool {
        false
    }

    fn printed(&self, _argv: &[String], _folder: &Path) -> Option<Vec<u8>> {
        None
    }
}

struct NotPaged;

impl Pager for NotPaged {
    fn took(&self, _command: &str, _text: &str) -> bool {
        panic!("a run without --pager reached the pager")
    }
}

fn no_request(_: &Request) -> Result<Response, NetworkError> {
    panic!("the run made a request")
}

/// Ask `saw mcp` to scan a path through the engine, giving the texts of its answer.
fn scanned(isolated: &Isolated, path: &str) -> Vec<String> {
    let environment = isolated.sandbox().env();
    let scan = |parsed: &Parsed, out: &mut dyn Write| {
        let needs = ScanRun { environment, now: NOW, clock: || Ok(NOW), output_is_terminal: false, error_is_terminal: false, release: "1.2.3", pager: &NotPaged, transport: &no_request, auditors: Arc::new(NoneInstalled), sign_in: &signed_out, verdict_heard: &|_, _| {} };
        scan::run(parsed, &needs, out, &mut Vec::new())
    };
    let no_audit = |_: &Parsed, _: &mut dyn Write| panic!("no audit was asked for");
    let needs = McpRun { scan: &scan, audit: &no_audit, govern: &|_: &[std::ffi::OsString]| Vec::new(), environment, release: "1.2.3" };
    let request = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "saw_scan_folder", "arguments": {"path": path}}});
    let mut output = Vec::new();
    serve(&needs, &mut format!("{request}\n").as_bytes(), &mut output).unwrap();
    let reply: Value = serde_json::from_slice(&output).unwrap();
    reply["result"]["content"].as_array().unwrap().iter().map(|part| part["text"].as_str().unwrap().to_string()).collect()
}

#[test]
fn a_clean_folder_gets_the_document_saw_scan_prints() {
    let isolated = Isolated::new("mcp-engine-clean").unwrap();
    let folder = isolated.folder("home/project").unwrap();
    fs::write(folder.join("index.js"), "console.log('hello');\n").unwrap();
    let texts = scanned(&isolated, &folder.display().to_string());
    assert_eq!(texts.len(), 3);
    assert_eq!(texts[0], "clean");
    let document: Value = serde_json::from_str(&texts[1]).unwrap();
    assert_eq!(document["results"][0]["target"], "~/project");
    assert_eq!(document["any_infected"], false);
    assert_eq!(texts[2], "saw 1.2.3");
}

#[test]
fn a_path_with_nothing_to_scan_is_not_verified() {
    let isolated = Isolated::new("mcp-engine-nothing").unwrap();
    let missing = isolated.root().join("home").join("missing");
    assert_eq!(scanned(&isolated, &missing.display().to_string()), vec!["not verified".to_string(), "saw 1.2.3".to_string()]);
}
