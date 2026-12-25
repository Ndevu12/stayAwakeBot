//! `saw scan --progress jsonl` covers the run with progress events on the error stream: the start, the
//! step that finds the targets, the sole target and its work, and the end with the run's status.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use serde_json::Value as Json;

use saw_cli::arguments::{self, Outcome};
use saw_cli::commands;
use saw_cli::commands::scan::{self, ScanRun, signed_out};
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::programs::auditors::AuditorPrograms;
use saw_platform::programs::pager::Pager;
use saw_platform::sandbox::Isolated;
use saw_utils::local_time::Now;

/// 2026-12-15T12:00:00Z.
const NOW: Now = Now { utc_microseconds: 1_797_336_000_000_000, local_offset_seconds: 0 };

/// Auditors none of which is installed.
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

fn events_of(isolated: &Isolated, argv: &[&str]) -> (Vec<Json>, String, u8) {
    let argv: Vec<String> = std::iter::once("scan").chain(argv.iter().copied()).map(String::from).collect();
    let Ok(Outcome::Run(parsed)) = arguments::parse(&commands::root(), &argv) else { panic!("refused: {argv:?}") };
    let needs = ScanRun { environment: isolated.sandbox().env(), now: NOW, clock: || Ok(NOW), output_is_terminal: false, error_is_terminal: false, release: "1.2.3", pager: &NotPaged, transport: &no_request, auditors: Arc::new(NoneInstalled), sign_in: &signed_out, verdict_heard: &|_, _| {} };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = scan::run(&parsed, &needs, &mut out, &mut err);
    let err = String::from_utf8(err).unwrap();
    let events = err.lines().filter(|line| line.starts_with('{')).map(|line| serde_json::from_str(line).unwrap()).collect();
    (events, err, status)
}

#[test]
fn a_sole_folder_is_covered_from_the_start_to_the_end() {
    let isolated = Isolated::new("scan-progress").unwrap();
    let folder = isolated.root().join("home").join("project");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("index.js"), "console.log('hello');\n").unwrap();
    let shown = folder.display().to_string();
    let (events, err, status) = events_of(&isolated, &[shown.as_str(), "--json", "--progress", "jsonl"]);
    assert_eq!(status, 0, "{err}");
    let kinds: Vec<&str> = events.iter().map(|event| event["event"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["start", "step", "target", "plan", "done"], "{err}");
    assert_eq!(events[0], serde_json::json!({"event": "start", "command": "scan"}));
    assert_eq!(events[2]["path"], shown.as_str());
    assert_eq!(events[3]["target"], "~/project");
    assert_eq!((events[3]["files"].as_u64(), events[3]["bytes"].as_u64(), events[3]["workers"].as_u64()), (Some(1), Some(22), Some(1)));
    assert_eq!(events[4], serde_json::json!({"event": "done", "exit": 0}));
}

#[test]
fn a_run_that_finds_nothing_ends_with_its_status() {
    let isolated = Isolated::new("scan-progress-nothing").unwrap();
    let missing = isolated.root().join("missing").display().to_string();
    let (events, err, status) = events_of(&isolated, &[missing.as_str(), "--progress", "jsonl"]);
    assert_eq!(status, 2, "{err}");
    assert_eq!(events.last().unwrap(), &serde_json::json!({"event": "done", "exit": 2}));
    assert!(err.contains("Nothing was scanned.\n"), "{err}");
}

/// A pager these runs never reach.
/// Refuse every request: a run here sends none.
fn no_request(_: &Request) -> Result<Response, NetworkError> {
    panic!("the run made a request")
}

struct NotPaged;

impl Pager for NotPaged {
    fn took(&self, _command: &str, _text: &str) -> bool {
        panic!("a run without --pager reached the pager")
    }
}
