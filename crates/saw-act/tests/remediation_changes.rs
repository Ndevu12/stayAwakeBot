//! Planned changes dedupe, editor settings lose only the injected settings, applying removes and
//! strips with the original kept, the rollback store is ignored once, and a recovery is written back.

use saw_act::remediation::changes::{Applying, Change, ChangeAction, GitignoreMarkers, ensure_ignored, plan, remove_paths, rollback_path, strip_settings_autorun};
use saw_act::remediation::oracle::{ABSENT, REFUSED};
use saw_act::remediation::{LoaderFingerprints, Recovery, apply_recovery};
use saw_detect::signatures::Signature;
use saw_model::finding::{Confidence, Finding, Remediation, Severity};
use saw_platform::sandbox::Isolated;

const BLOB: &str = "q8Zr1Xv0TnYp3Lk7Wb2Hc9Jd4Mf6Gs5Ae0Rt8Uy1Io3Pa7Sd2Fg9Hj4Kl6Zx5Cv0Bn8Mq1We3Rt7Yu2Io9Pa4Sd6Fg5Hj0Kl8Zx1Cv3Bn7Mq2We9Rt4Yu6Io5Pa0Sd8Fg1Hj3Kl7Zx2Cv9Bn4Mq6We5Rt0Yu8Io1Pa3Sd7Fg2Hj9Kl4Zx6Cv5Bn0Mq8We1Rt3Yu7Io2Pa9Sd4Fg6Hj5Kl0Zx8Cv1";

fn signatures() -> Vec<Signature> {
    saw_engine::policy::packaged_signatures().unwrap().every_signature().into_iter().cloned().collect()
}

fn finding(path: &str, remediation: Remediation, description: &str) -> Finding {
    Finding {
        signature_id: "s".into(), category: "c".into(), severity: Severity::High, path: path.into(), description: description.into(), remediation,
        line: None, evidence: None, vector: None, confidence: Confidence::Confirmed, related_paths: Vec::new(), payload_paths: Vec::new(),
        commit_sha: None, refs: Vec::new(), composed_evidence: false, advisory_only: false, fix_advice: None, fixed_version: None,
        dependency_state: None, fix_command: None, package: None, package_name: None, reference: None, also_reads: Vec::new(), went_in: None,
        pre_existing: None, outside_checked_out_history: false, matched_text: None,
        test: false,
        dated_with: Vec::new(),
        only_in_git: false,
    }
}

#[test]
fn a_plan_keeps_one_change_per_path_with_the_last_note() {
    let findings = [
        finding("a.js", Remediation::RemoveFile, "first"),
        finding(".vscode/settings.json", Remediation::RemoveForeignVscode, "x"),
        finding("a.js", Remediation::RemoveFile, "second"),
        finding("..", Remediation::RemoveFile, "parent"),
        finding("b.js", Remediation::Manual, "manual"),
    ];
    let planned = plan(&findings);
    assert_eq!(planned.len(), 2);
    assert_eq!((planned[0].action, planned[0].path.as_str(), planned[0].detail.as_str()), (ChangeAction::Remove, Some("a.js"), "second"));
    assert_eq!(planned[1].action, ChangeAction::StripSettings);
}

#[test]
fn settings_lose_only_the_injected_settings_and_keep_their_comments() {
    let text = "{\n  // mine\n  \"editor.tabSize\": 2,\n  \"task.allowAutomaticTasks\": \"on\",\n  \"tasks\": [{\"label\": \"x\"}],\n  \"debug.openDebug\": \"neverOpen\"\n}\n";
    assert_eq!(strip_settings_autorun(text).unwrap(), "{\n  // mine\n  \"editor.tabSize\": 2\n}\n");
    assert_eq!(strip_settings_autorun("{\"editor.tabSize\": 2}").unwrap(), "{\"editor.tabSize\": 2}");
}

#[test]
fn applying_removes_and_strips_with_the_original_kept() {
    let sandbox = Isolated::new("remediation-changes-apply").unwrap();
    let root = sandbox.folder("repo").unwrap();
    sandbox.file("repo/evil.js", b"EVIL\n").unwrap();
    sandbox.file("repo/raw/settings.json", b"{\"a\": \"x\xff\", \"task.allowAutomaticTasks\": \"on\"}\n").unwrap();
    let rollback = rollback_path(&root);
    let markers = GitignoreMarkers::new(&signatures()).unwrap();
    let applier = Applying { root: &root, rollback: Some(&rollback), gitignore_markers: &markers, condemned: None };
    let changes = [
        Change { action: ChangeAction::Remove, path: "evil.js".into(), detail: String::new() },
        Change { action: ChangeAction::Remove, path: "gone.js".into(), detail: String::new() },
        Change { action: ChangeAction::StripSettings, path: "raw/settings.json".into(), detail: String::new() },
        Change { action: ChangeAction::Remove, path: ".".into(), detail: String::new() },
    ];
    let mut skipped = Vec::new();
    let applied = applier.apply(&changes, &mut |path, reason| skipped.push((path.with_surrogates_replaced(), reason.to_string()))).unwrap();
    assert_eq!(applied.len(), 2);
    assert_eq!(skipped, [("gone.js".into(), ABSENT.into()), (".".into(), REFUSED.into())]);
    assert!(!root.join("evil.js").exists());
    assert_eq!(std::fs::read(rollback.join("evil.js")).unwrap(), b"EVIL\n");
    assert_eq!(std::fs::read(root.join("raw/settings.json")).unwrap(), b"{\"a\": \"x\xff\"}\n");
}

#[test]
fn the_rollback_store_is_ignored_once() {
    let sandbox = Isolated::new("remediation-changes-ignore").unwrap();
    let root = sandbox.folder("repo").unwrap();
    sandbox.file("repo/.gitignore", b"node_modules").unwrap();
    assert!(ensure_ignored(&root).unwrap());
    assert!(!ensure_ignored(&root).unwrap());
    let written = std::fs::read_to_string(root.join(".gitignore")).unwrap();
    assert_eq!(written, "node_modules\n\n# Remediation rollback copies (kept local, never committed)\n.saw/\n");
}

#[test]
fn a_recovery_is_written_back_with_the_original_kept() {
    let sandbox = Isolated::new("remediation-changes-write-back").unwrap();
    let root = sandbox.folder("repo").unwrap();
    let clean = "const config = {a: 1};\nexport default config;\n";
    let infected = format!("{clean}{}bal['!']='{BLOB}';\n", "glo");
    sandbox.file("repo/a.js", infected.as_bytes()).unwrap();
    let fingerprints = LoaderFingerprints::new(&signatures()).unwrap();
    let rollback = rollback_path(&root);
    let recovery = Recovery { path: "a.js".into(), clean_rev: "c".into(), label: "l".into(), diff: String::new(), clean_text: clean.into(), excised: false };
    assert!(apply_recovery(&root, &recovery, &rollback, &fingerprints).unwrap());
    assert_eq!(std::fs::read_to_string(root.join("a.js")).unwrap(), clean);
    assert_eq!(std::fs::read_to_string(rollback.join("a.js")).unwrap(), infected);
    let wrong = Recovery { clean_text: "other\n".into(), ..recovery };
    assert!(!apply_recovery(&root, &wrong, &rollback, &fingerprints).unwrap());
}

#[cfg(unix)]
#[test]
#[cfg_attr(target_os = "macos", ignore = "the disk refuses names that are not UTF-8")]
fn a_payload_whose_name_is_not_utf8_is_planned_and_removed_by_its_exact_name() {
    use std::os::unix::ffi::OsStrExt;
    let sandbox = Isolated::new("remediation-changes-raw-name").unwrap();
    let root = sandbox.folder("repo").unwrap();
    let name = std::ffi::OsStr::from_bytes(b"pay\xff.js");
    std::fs::write(root.join(name), b"EVIL\n").unwrap();
    std::fs::write(root.join("pay\u{fffd}.js"), b"kept\n").unwrap();
    let path = saw_utils::encodings::surrogate_escape::decoded(b"pay\xff.js");
    let mut named = finding("x", Remediation::RemoveFile, "raw");
    named.path = path.clone();
    let planned = plan(&[named]);
    assert_eq!(planned[0].path, path);
    let markers = GitignoreMarkers::new(&signatures()).unwrap();
    let rollback = rollback_path(&root);
    let applier = Applying { root: &root, rollback: Some(&rollback), gitignore_markers: &markers, condemned: None };
    assert_eq!(applier.apply(&planned, &mut |_, _| {}).unwrap(), planned);
    assert!(!root.join(name).exists());
    assert!(rollback.join(name).exists());
    assert!(root.join("pay\u{fffd}.js").exists());
}

#[cfg(unix)]
#[test]
fn a_chosen_link_that_leads_nowhere_is_removed() {
    let sandbox = Isolated::new("changes-broken-link").unwrap();
    let root = sandbox.folder("repo").unwrap();
    std::os::unix::fs::symlink("gone.js", root.join("chosen.js")).unwrap();
    let done = remove_paths(&root, &["chosen.js".into(), "absent.js".into()], &rollback_path(&root), "chosen").unwrap();
    assert_eq!(done.iter().map(|change| change.path.clone()).collect::<Vec<_>>(), ["chosen.js".into()]);
    assert!(!root.join("chosen.js").is_symlink());
}

#[test]
fn an_editor_file_named_in_other_capitals_is_planned_under_the_repositorys_name() {
    let planned = plan(&[
        finding(".VSCODE/Tasks.json", Remediation::RemoveForeignVscode, "x"),
        finding(".vscode/SETTINGS.JSON", Remediation::RemoveForeignVscode, "x"),
    ]);
    let shown: Vec<(ChangeAction, Option<&str>)> = planned.iter().map(|change| (change.action, change.path.as_str())).collect();
    assert_eq!(shown, vec![(ChangeAction::Remove, Some(".VSCODE/Tasks.json")), (ChangeAction::StripSettings, Some(".vscode/SETTINGS.JSON"))]);
}
