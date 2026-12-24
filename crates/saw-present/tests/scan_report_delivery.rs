//! Tests for a scan report's delivery: the terminal report, the report files and their links, the
//! SARIF log, the full report a large scan keeps, the pointer and the line for each finished target.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use saw_model::scan_report::{ScanReport, ScanResult};
use saw_model::signature_words::SignatureWords;
use saw_platform::sandbox::Isolated;
use saw_present::scan_output::delivery::{Delivery, deliver, file_uri, path_link, report_pointer, spills, write_bundle};
use saw_present::scan_output::target_line::{finished_target_line, stopped_target_line};

fn result(target: &str) -> ScanResult {
    serde_json::from_value(serde_json::json!({"target": target, "source": "local"})).unwrap()
}

fn report(targets: usize) -> ScanReport {
    ScanReport { generated_at: "2026-12-15T12:00:00+00:00".to_string(), results: (0..targets).map(|n| result(&format!("t{n}"))).collect(), unused_allowlist_rules: Vec::new() }
}

fn delivery<'a>(reports_dir: Option<&'a Path>, sarif: Option<&'a Path>) -> Delivery<'a> {
    Delivery { json: false, live: false, output_colour: false, error_colour: false, sarif, reports_dir, release: "1.2.3", paging: None, alerts: None }
}

fn delivered(isolated: &Isolated, report: &ScanReport, delivery: &Delivery) -> (String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    deliver(report, &SignatureWords::default(), delivery, isolated.sandbox().scratch(), &mut out, &mut err).unwrap();
    (String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
}

#[test]
fn a_report_spills_above_25_targets_or_200_findings_and_advisories_without_json() {
    assert!(!spills(&report(25), false));
    assert!(spills(&report(26), false));
    assert!(!spills(&report(26), true));
}

#[test]
fn a_small_report_prints_on_the_terminal_and_writes_nothing() {
    let isolated = Isolated::new("deliver-terminal").unwrap();
    let (out, err) = delivered(&isolated, &report(1), &delivery(None, None));
    assert!(out.starts_with("Security scan \u{2014} 2026-12-15T12:00:00+00:00\n"), "{out}");
    assert_eq!(err, "");
}

#[test]
fn the_report_files_are_written_and_pointed_at() {
    let isolated = Isolated::new("deliver-files").unwrap();
    let folder = isolated.root().join("reports");
    let sarif = isolated.root().join("logs").join("scan.sarif");
    let (_, err) = delivered(&isolated, &report(1), &delivery(Some(&folder), Some(&sarif)));
    assert!(err.starts_with(&format!("SARIF written to {}\n", sarif.display())), "{err}");
    assert!(err.contains("A copy of this report is saved:\n"), "{err}");
    assert_eq!(fs::metadata(folder.join("latest.json")).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(fs::read_to_string(folder.join("latest.md")).unwrap().starts_with("# Security scan"));
    assert!(fs::read_to_string(&sarif).unwrap().contains(r#""version": "1.2.3""#));
}

#[test]
fn a_large_report_keeps_the_full_report_and_says_why() {
    let isolated = Isolated::new("deliver-spill").unwrap();
    let (_, err) = delivered(&isolated, &report(26), &delivery(None, None));
    assert!(err.contains("The full report, with everything this scan found in 26 repositories:\n"), "{err}");
    let kept = isolated.root().join("home/.local/state/saw/reports/the-full-report");
    let folder = fs::read_dir(&kept).unwrap().next().unwrap().unwrap().path();
    assert!(folder.join("latest.json").is_file() && folder.join("latest.md").is_file());
}

#[test]
fn the_bundle_follows_a_trusted_link_at_its_markdown_and_replaces_one_at_its_json() {
    let isolated = Isolated::new("deliver-links").unwrap();
    let folder = isolated.folder("reports").unwrap();
    let markdown = isolated.file("elsewhere/kept.md", b"").unwrap();
    let json = isolated.file("elsewhere/kept.json", b"").unwrap();
    symlink(&markdown, folder.join("latest.md")).unwrap();
    symlink(&json, folder.join("latest.json")).unwrap();
    write_bundle(&folder, &report(1), &SignatureWords::default()).unwrap();
    assert!(fs::read_to_string(&markdown).unwrap().starts_with("# Security scan"));
    assert_eq!(fs::read(&json).unwrap(), b"");
    assert!(!fs::symlink_metadata(folder.join("latest.json")).unwrap().file_type().is_symlink());
}

#[test]
fn a_path_link_is_plain_text_without_colour_and_an_osc_8_link_with_it() {
    assert_eq!(path_link(Path::new("a\x1bb/latest.md"), false), "a b/latest.md");
    assert_eq!(file_uri(Path::new("/a b/é/~x_y.md")), "file:///a%20b/%C3%A9/~x_y.md");
    let isolated = Isolated::new("deliver-link").unwrap();
    let file = isolated.file("latest.md", b"").unwrap();
    let shown = file.display().to_string();
    let expected = format!("\x1b]8;;{}\x1b\\\x1b[1;36m{shown}\x1b[0m\x1b]8;;\x1b\\", file_uri(&file));
    assert_eq!(path_link(&file, true), expected);
}

#[test]
fn the_pointer_shows_a_long_path_whole() {
    let folder = format!("/home/operator/{}", "a-long-folder-name/".repeat(30));
    let pointer = report_pointer(&Path::new(&folder).join("latest.md"), true, "", false);
    assert!(pointer.contains(&format!("{folder}latest.md\n")), "{pointer}");
    assert!(pointer.contains(&format!("{folder}latest.json\n")), "{pointer}");
}

#[test]
fn the_pointer_names_both_files_between_rules() {
    let rule = "\u{2500}".repeat(72);
    let pointer = report_pointer(Path::new("r/latest.md"), false, "", false);
    assert_eq!(pointer, format!("{rule}\nA copy of this report is saved:\n  \u{2192} r/latest.md\n    for tools: r/latest.json\n{rule}"));
    assert!(report_pointer(Path::new("r/latest.md"), true, "", true).contains("found:  (click a path to open it)\n"));
}

#[test]
fn a_finished_target_line_names_its_place_verdict_and_findings() {
    assert_eq!(finished_target_line(2, 26, &result("~/a")), "  [2/26] [clean   ]  ~/a  (0 findings)");
    let failed = ScanResult { error: Some("unreadable".to_string()), ..result("b") };
    assert_eq!(finished_target_line(1, 2, &failed), "  [1/2] [ERROR   ]  b  (0 findings)");
}

#[test]
fn a_stopped_target_line_names_why_its_scan_stopped() {
    assert_eq!(stopped_target_line(3, 8, "~/c", "the scan stopped"), "  [3/8] [ERROR   ]  ~/c  (the scan stopped)");
}
