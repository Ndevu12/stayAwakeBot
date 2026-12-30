//! The host judge's shared types: the finding, the response sequencing, a check's outcome and the
//! audit document.

use saw_domains::host::document::{as_document, shown};
use saw_domains::host::models::{
    could_not_read, display_rank, incident_tier, rotation_safety, HygieneIssue, IncidentTier, RotationSafety,
};
use saw_domains::host::outcome::{run_probe, CheckState, CheckStopped};
use saw_domains::host::live_processes::{check_live_processes, fingerprint};
use saw_model::documents::audit::RotationVerdict;
use saw_platform::processes::Snapshot;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::writing::{to_string, Style};

fn warning(id: &str) -> HygieneIssue {
    HygieneIssue::new(id, "warning", "Title", "Detail", "Fix")
}

#[test]
fn an_issue_serializes_every_field_in_main_order() {
    let text = to_string(&warning("x"), Style::LINE).unwrap();
    assert_eq!(
        text,
        r#"{"id": "x", "severity": "warning", "title": "Title", "detail": "Detail", "remediation": "Fix", "command": null, "reference": null}"#
    );
}

#[test]
fn active_persistence_dominates_rotation_and_is_shown_critical() {
    let ids = ["host-drop-artifacts-staging", "os-service-persistence", "persistence-surface-unverified"];
    assert_eq!(rotation_safety(&ids), RotationSafety::UnsafePersistence);
    assert_eq!(incident_tier(&ids), Some(IncidentTier::ActivePersistence));
    assert_eq!(display_rank("os-service-persistence", "warning"), "critical");
    assert_eq!(display_rank("os-service-persistence", "info"), "info");
    assert_eq!(rotation_safety(&["host-drop-artifact-weak"]), RotationSafety::SafePendingCheck);
    assert_eq!(rotation_safety(&[]), RotationSafety::Safe);
}

#[test]
fn a_check_that_fails_or_goes_half_blind_is_blocked() {
    let failed = run_probe("editors", || Err(CheckStopped { kind: "OSError".into(), message: "gone".into() }), None, true);
    assert_eq!(failed.state, CheckState::Blocked);
    assert_eq!(failed.issues[0].id, "surface-check-blocked");
    assert_eq!(failed.reason.as_deref(), Some("OSError: gone."));
    let half_blind = || Ok(Some("Half blind.".to_string()));
    let partial = run_probe("remote", || Ok(vec![warning("x")]), Some(&half_blind), false);
    assert_eq!(partial.state, CheckState::Blocked);
    assert_eq!(partial.issues.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(), ["x", "check-blocked"]);
    assert!(!partial.established());
    assert_eq!(run_probe("clean", || Ok(Vec::new()), None, false).state, CheckState::CheckedClean);
}

#[test]
fn a_blocked_check_makes_the_document_incomplete() {
    let blocked = run_probe("remote", || Err(CheckStopped { kind: "E".into(), message: "m".into() }), None, false);
    let found = run_probe("autorun", || Ok(vec![could_not_read(&["/a"])]), None, false);
    let document = as_document(std::slice::from_ref(&blocked), &[]);
    assert_eq!(document.rotation.verdict, RotationVerdict::Incomplete);
    assert!(document.findings.is_empty());
    assert_eq!(document.incomplete[0].probe, "remote");
    assert_eq!(as_document(&[blocked, found], &[]).rotation.verdict, RotationVerdict::Unsafe);
}

#[test]
fn a_long_field_is_cut_and_marked() {
    assert_eq!(shown(&"x".repeat(5000)).chars().count(), 4000 + " […]".chars().count());
    assert_eq!(shown(" a\nb "), "a b");
}

#[test]
fn unreadable_processes_are_reported_unknown() {
    let snapshot = Snapshot { processes: Vec::new(), unreadable: 0, supported: false };
    let issues = check_live_processes(&snapshot, |_| Ok(Default::default())).unwrap();
    assert_eq!(issues[0].id, "process-arguments-not-readable");
    assert_eq!(fingerprint(""), "");
    assert_eq!(fingerprint("abc").len(), 12);
}

#[test]
fn a_finding_keeps_lone_surrogates_and_the_document_writes_them_as_main_does() {
    let path = SurrogateText::from_code_points(vec![0x2f, 0x61, 0xdcff]);
    let found = HygieneIssue::new("editor-auto-run", "warning", path.clone(), "Detail", "Fix").with_command(path.clone()).with_reference("r");
    let outcome = run_probe("editors", || Ok(vec![found]), None, false);
    let document = to_string(&as_document(&[outcome], &[]), Style::LINE).unwrap();
    assert!(document.contains(r#""title": "/a", "#));
    assert!(document.contains(r#""command": "/a\udcff", "reference": "r""#));
    assert_eq!(could_not_read(&[path]).detail.code_points().iter().filter(|point| **point == 0xdcff).count(), 1);
}
