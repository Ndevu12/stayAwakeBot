//! Progress events are written one JSON object per line, as main's `json.dumps` writes them, and a
//! covered run always says it finished.

use std::panic::{AssertUnwindSafe, catch_unwind};

use saw_present::progress_events::{ProgressEvents, StepAt, TargetPlan, covering, step_id, without_ellipsis};
use saw_utils::encodings::surrogate_text::SurrogateText;

fn lines(written: &[u8]) -> Vec<String> {
    String::from_utf8(written.to_vec()).unwrap().lines().map(str::to_string).collect()
}

#[test]
fn a_step_is_named_from_its_words() {
    assert_eq!(step_id("Checking Credentials…"), "checking-credentials");
    assert_eq!(step_id("  ...  "), "step");
    assert_eq!(step_id("İstanbul"), "i-stanbul");
    assert_eq!(step_id(&"ab ".repeat(40)).chars().count(), 80);
    assert_eq!(without_ellipsis(" reading the cache ... "), "reading the cache");
}

#[test]
fn every_event_is_written_as_main_writes_it() {
    let mut written = Vec::new();
    let events = ProgressEvents::new("scan", true, &mut written);
    events.start(Some(2)).unwrap();
    events.step("reading…", "reading…", StepAt { index: Some(1), of: Some(2) }).unwrap();
    events.step("blank", " ... ", StepAt::default()).unwrap();
    events.target(&SurrogateText::from("/r\u{e9}po"), StepAt { index: None, of: Some(1) }).unwrap();
    let plan = TargetPlan { files: 1, bytes: 2, commits: 3, workers: 4, estimate_seconds: 5, budget_seconds: 6 };
    events.plan(&SurrogateText::from("/repo"), plan).unwrap();
    events.progress(&SurrogateText::from("/repo"), "walk", None, 7).unwrap();
    events.done(0).unwrap();
    events.done(1).unwrap();
    drop(events);
    assert_eq!(lines(&written), [
        r#"{"event": "start", "command": "scan", "steps": 2}"#,
        r#"{"event": "step", "id": "reading", "label": "reading", "index": 1, "of": 2}"#,
        r#"{"event": "target", "path": "/r\u00e9po", "of": 1}"#,
        r#"{"event": "plan", "target": "/repo", "files": 1, "bytes": 2, "commits": 3, "workers": 4, "estimate_seconds": 5, "budget_seconds": 6}"#,
        r#"{"event": "progress", "target": "/repo", "phase": "walk", "total": 7}"#,
        r#"{"event": "done", "exit": 0}"#,
    ]);
}

#[test]
fn silent_events_write_nothing() {
    let mut written = Vec::new();
    let returned = covering("audit", false, &mut written, 2, |events| {
        assert!(!events.enabled());
        events.start(None)?;
        Ok::<u8, std::io::Error>(1)
    });
    assert_eq!(returned.unwrap(), 1);
    assert!(written.is_empty());
    assert!(!ProgressEvents::silent().enabled());
}

#[test]
fn a_covered_run_reports_its_status_or_the_unfinished_one() {
    let mut written = Vec::new();
    let failed: Result<u8, &str> = covering("audit", true, &mut written, 2, |_| Err("raised"));
    assert_eq!(failed, Err("raised"));
    assert_eq!(lines(&written), [r#"{"event": "start", "command": "audit"}"#, r#"{"event": "done", "exit": 2}"#]);

    let mut written = Vec::new();
    let panicked = catch_unwind(AssertUnwindSafe(|| covering::<()>("audit", true, &mut written, 2, |_| panic!("stopped"))));
    assert!(panicked.is_err());
    assert_eq!(lines(&written).last().unwrap(), r#"{"event": "done", "exit": 2}"#);

    let mut written = Vec::new();
    assert_eq!(covering::<()>("audit", true, &mut written, 2, |_| Ok(3)), Ok(3));
    assert_eq!(lines(&written).last().unwrap(), r#"{"event": "done", "exit": 3}"#);
}
