#![cfg(unix)]
//! `saw investigate --from` analyses an evidence folder with no network: it writes the report folder
//! beside the evidence, and refuses a folder whose files changed after collection.

mod support;
#[allow(dead_code)]
#[path = "../../saw-domains/tests/support/evidence_folders.rs"]
mod evidence_folders;

use std::fs;
use std::path::Path;

use evidence_folders::{collected, committed, loader_line, logged, manifested, repository};
use saw_platform::sandbox::Isolated;
use support::kept::Home;
use support::run_in;

const SAW: &str = env!("CARGO_BIN_EXE_saw");

#[test]
fn an_evidence_folder_is_reported_beside_it_and_a_changed_byte_is_refused() {
    let home = Home::new(Isolated::new("investigate-from-evidence").unwrap());
    let isolated = &home.sandbox;
    let case = isolated.folder("case").unwrap();
    let evidence = case.join("evidence");
    let repo = repository(isolated, "web");
    let root = committed(isolated, &repo, &[("README.md", Some("web\n"))], "start");
    let infected = committed(isolated, &repo, &[("app/run.js", Some(&loader_line()))], "update");
    collected(isolated, &repo, &evidence, "acct", "web", &format!("[{}]", logged("push", "mallory", "2025-01-01T00:10:00Z", &root, &infected)));
    manifested(&evidence, &["acct"]);
    let evidence_text = evidence.display().to_string();

    let done = run_in(Path::new(SAW), &["investigate", "--from", &evidence_text], &case, &home.variables());
    let printed = String::from_utf8_lossy(&done.stdout);
    assert!(printed.starts_with("acct/web: infected now: a branch tip holds a payload. Follow its steps in cleanup.md.\n"), "{}", done.said());
    assert!(printed.ends_with(&format!("Report: {}\nEvidence: {evidence_text}\n", case.join("report").display())), "{}", done.said());
    for report in ["investigation.json", "incident.md", "incident.html", "cleanup.md", "indicators.csv", "timeline.csv"] {
        assert!(case.join("report").join(report).is_file(), "{report} missing: {}", done.said());
    }
    assert!(!done.said().contains("goes online"), "{}", done.said());

    let log = evidence.join("acct").join("web.pushlog.json");
    let original = fs::read(&log).unwrap();
    let mut bytes = original.clone();
    bytes[0] = b' ';
    fs::write(&log, bytes).unwrap();
    fs::remove_dir_all(case.join("report")).unwrap();
    let refused = run_in(Path::new(SAW), &["investigate", "--from", &evidence_text], &case, &home.variables());
    assert!(!refused.success(), "{}", refused.said());
    assert!(refused.said().contains("the evidence file acct/web.pushlog.json does not have the sha256 the manifest records"), "{}", refused.said());
    assert!(!case.join("report").exists(), "{}", refused.said());

    fs::write(&log, original).unwrap();
    fs::write(evidence.join("acct").join("added.pushlog.json"), "[]").unwrap();
    let added = run_in(Path::new(SAW), &["investigate", "--from", &evidence_text], &case, &home.variables());
    assert!(added.said().contains("the evidence file acct/added.pushlog.json is not one the manifest lists"), "{}", added.said());
}
