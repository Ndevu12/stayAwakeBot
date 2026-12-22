//! A payload value in a checkout's git settings is taken out as that one value, a hook file is left and
//! named, and a finding the settings no longer hold is called absent.
#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};

use saw_act::remediation::git_settings::{SettingsRemoval, SettingsTaker};
use saw_detect::matchers::git_exec_surface::{GitExecSurfaceMatcher, SawsOwnHooks};
use saw_detect::obfuscation::analyze_file;
use saw_detect::signatures::Signature;
use saw_engine::examiner::registry::corroborators;
use saw_engine::policy::packaged_signatures;
use saw_git::{Folders, Git};
use saw_model::finding::Finding;
use saw_platform::files::LocalDisk;
use saw_platform::sandbox::Isolated;
use saw_utils::json::reading::loads;
use serde_json::json;

const PAYLOAD: &str = concat!("glo", "bal['_V']='8-12';");

/// A finding of a confirmed payload at a path with its evidence.
fn finding(path: &str, evidence: &str) -> Finding {
    serde_json::from_value(json!({
        "signature_id": "git-exec-payload", "category": "c", "severity": "high", "path": path, "description": "d",
        "remediation": "manual", "line": null, "evidence": evidence, "vector": null, "confidence": "confirmed",
        "related_paths": [], "payload_paths": [], "commit_sha": null, "refs": [], "composed_evidence": false,
        "advisory_only": false, "fix_advice": null, "fixed_version": null, "dependency_state": null, "fix_command": null,
        "package": null, "package_name": null, "reference": null, "also_reads": [],
    }))
    .unwrap()
}

/// A checkout whose git settings hold the given text, built by hand.
fn checkout(sandbox: &Isolated, settings: &str) -> PathBuf {
    let root = sandbox.folder("project").unwrap();
    sandbox.file("project/.git/HEAD", b"ref: refs/heads/main\n").unwrap();
    sandbox.folder("project/.git/objects").unwrap();
    sandbox.folder("project/.git/refs/heads").unwrap();
    let config = format!("[core]\n\trepositoryformatversion = 0\n\tbare = false\n{settings}");
    sandbox.file("project/.git/config", config.as_bytes()).unwrap();
    root
}

/// Take the payload settings the findings name out of a checkout.
fn take_out(sandbox: &Isolated, root: &Path, findings: &[Finding]) -> SettingsRemoval {
    let every: Vec<Signature> = packaged_signatures().unwrap().every_signature().into_iter().cloned().collect();
    take_out_knowing(sandbox, root, findings, &every)
}

/// Take them out grading with the given signatures.
fn take_out_knowing(sandbox: &Isolated, root: &Path, findings: &[Finding], every: &[Signature]) -> SettingsRemoval {
    let folders = Folders { empty_hooks: sandbox.folder("saw/hooks").unwrap(), neutral: sandbox.folder("saw/neutral").unwrap() };
    let git = Git::new(folders, sandbox.sandbox().env().os_variables().clone());
    let hooks = SawsOwnHooks { claims_to_be_saws: Box::new(|_| Ok(false)), is_exactly_saws: Box::new(|_| Ok(false)) };
    let matcher = GitExecSurfaceMatcher::new(corroborators(), every.to_vec(), hooks, Box::new(analyze_file));
    let disk = LocalDisk::new(sandbox.sandbox().env().home());
    let taker = SettingsTaker { git: &git, pass: None, matcher: &matcher, every_signature: every, disk: &disk, max_file_bytes: 2_000_000 };
    taker.take_out_payload_settings(root, findings)
}

#[test]
fn only_the_payload_value_of_a_setting_is_taken_out() {
    let sandbox = Isolated::new("git-settings-value").unwrap();
    let helper = format!("!node -e \"{PAYLOAD}\"");
    let root = checkout(&sandbox, &format!("[credential]\n\thelper = store\n\thelper = {helper}\n"));
    let removal = take_out(&sandbox, &root, &[finding(".git/config", &format!("credential.helper = !node -e {PAYLOAD}"))]);
    assert_eq!(removal.stripped, vec![".git/config".to_string()], "{removal:?}");
    let left = fs::read_to_string(root.join(".git/config")).unwrap();
    assert!(left.contains("helper = store") && !left.contains(PAYLOAD), "{left}");
}

#[test]
fn a_hooks_folder_file_is_left_and_named() {
    let sandbox = Isolated::new("git-settings-hook-file").unwrap();
    let root = checkout(&sandbox, "");
    let hook = sandbox.file("project/.git/hooks/pre-commit", format!("#!/usr/bin/env node\n{PAYLOAD}\n").as_bytes()).unwrap();
    fs::set_permissions(&hook, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let removal = take_out(&sandbox, &root, &[finding(".git/hooks/pre-commit", "pre-commit")]);
    assert_eq!(removal.left_paths, vec![".git/hooks/pre-commit".to_string()], "{removal:?}");
    assert!(hook.exists());
}

#[test]
fn a_finding_the_settings_no_longer_hold_is_absent() {
    let sandbox = Isolated::new("git-settings-absent").unwrap();
    let root = checkout(&sandbox, "");
    let removal = take_out(&sandbox, &root, &[finding(".git/config", "credential.helper = gone")]);
    assert_eq!(removal.absent, vec![".git/config".to_string()]);
    assert!(removal.stripped.is_empty() && removal.left_reasons.is_empty());
}

#[test]
fn a_check_that_fails_leaves_each_reported_setting_unread_and_says_why() {
    let sandbox = Isolated::new("git-settings-failed-check").unwrap();
    let settings = format!("[credential]\n\thelper = !node -e \"{PAYLOAD}\"\n");
    let root = checkout(&sandbox, &settings);
    let unreadable = loads(r#"{"id": "broken", "matcher": "content", "pattern": "("}"#).unwrap();
    let removal = take_out_knowing(&sandbox, &root, &[finding(".git/config", "credential.helper")], &[Signature::new(unreadable)]);
    assert_eq!((removal.unread, removal.stripped), (vec![".git/config".to_string()], Vec::new()));
    assert!(removal.left_reasons[0].contains("could not be checked"), "{:?}", removal.left_reasons);
}
