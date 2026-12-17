//! Tests for the commits' payload check on a stored version holding CRLF line endings and NUL bytes.

#![cfg(unix)]

#[allow(dead_code)]
mod support {
    pub mod planner_folders;
}

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use saw_detect::obfuscation::analyze_delta;
use saw_detect::matchers::Matcher;
use saw_detect::matchers::content::{ContentMatcher, Corroborators};
use saw_detect::matchers::git_history::{GitHistoryMatcher, Limits};
use saw_detect::signatures::signatures_from_text;
use saw_engine::examiner::local::GitAccess;
use saw_engine::examiner::matchers::MatcherSet;
use saw_engine::planner::LocalPlanner;
use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_engine::scan::LocalScan;
use saw_git::Pass;
use saw_platform::deadline::Deadline;
use saw_platform::sandbox::Isolated;
use support::planner_folders::{git_for, options, pattern};

/// The signatures: a payload whose pattern holds a CRLF line ending, and the evil-merge signature the commits' check needs.
const SIGNATURES: &str = r#"signatures:
  - {id: crlf-payload, category: c, severity: critical, matcher: content, description: d, confidence: confirmed, pattern: "first\\r\\nsecond"}
  - {id: evil-merge-payload, category: evil-merge, severity: critical, matcher: git-history, confidence: confirmed, kind: evil-merge, description: d, remediation: report}
"#;

/// The payload's bytes with CRLF line endings and a NUL byte inside its first word.
const WRITTEN: &[u8] = b"// lead\r\nfir\0st\r\nsecond\r\n";

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", "-c", "core.hooksPath=/dev/null"])
        .args(args)
        .current_dir(repo)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[test]
fn a_written_version_with_crlf_and_nul_bytes_is_judged_as_the_tree_scan_judges_its_bytes() {
    let isolated = Isolated::new("commit-payload-reading").unwrap();
    let repo = isolated.folder("repo").unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    fs::write(repo.join("payload.js"), b"first second\r\n").unwrap();
    git(&repo, &["add", "payload.js"]);
    git(&repo, &["commit", "-q", "-m", "clean"]);
    fs::write(repo.join("payload.js"), WRITTEN).unwrap();
    git(&repo, &["add", "payload.js"]);
    git(&repo, &["commit", "-q", "-m", "payload"]);
    let wrote = git(&repo, &["rev-parse", "HEAD"]);

    let git_runner = git_for(&isolated);
    let pass = Pass::default();
    let options = options(&[]);
    let config = isolated.file("saw.yml", b"{}\n").unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches: Switches::default() };
    let policy = resolve(&request).policy.unwrap();
    let signatures = signatures_from_text(SIGNATURES, "test").unwrap();
    let every: Vec<_> = signatures.every_signature().into_iter().cloned().collect();
    let corroborators = || Corroborators::new(Box::new(|_| Ok(false)));
    let matchers = MatcherSet::new(vec![
        Box::new(ContentMatcher::new(corroborators())) as Box<dyn Matcher>,
        Box::new(GitHistoryMatcher::new(Box::new(analyze_delta), corroborators(), every, Limits::default())),
    ]);
    let home = isolated.sandbox().env().home();
    let planner = LocalPlanner::new(&git_runner, Some(&pass), home.clone(), &options);
    let plan = planner.resolve_local_targets(&[pattern(&repo)]).unwrap();
    let scan = LocalScan {
        planner: &planner,
        options: &options,
        signatures: &signatures,
        matchers: &matchers,
        allowlist: policy.allowlist(),
        home,
        git: Some(GitAccess { git: &git_runner, pass: Some(&pass), scratch: isolated.sandbox().scratch(), copies: None }),
        date_findings: false,
        deadline: Deadline::none(),
    };
    let judged = scan.scan(&plan.targets[0], "target");

    let on_payload = |commit_payload: bool| -> BTreeSet<String> {
        judged
            .findings()
            .iter()
            .filter(|finding| finding.shown_path().ends_with("payload.js") && (finding.vector.as_deref() == Some("commit-payload")) == commit_payload)
            .map(|finding| finding.signature_id.clone())
            .collect()
    };
    assert_eq!(on_payload(false), BTreeSet::from(["crlf-payload".to_string()]), "{:?}", judged.findings());
    assert_eq!(on_payload(true), on_payload(false), "{:?}", judged.findings());
    let commits: Vec<_> = judged.findings().iter().filter(|finding| finding.vector.as_deref() == Some("commit-payload")).map(|finding| finding.commit_sha.clone()).collect();
    assert_eq!(commits, vec![Some(wrote)]);
}
