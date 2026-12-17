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
use saw_detect::signatures::{Signatures, load_signatures, signatures_from_text};
use saw_model::finding::{Confidence, Finding, Severity};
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

/// The findings of a scan of a repository and its history, held to the signatures given.
fn scanned(isolated: &Isolated, repo: &Path, signatures: &Signatures) -> Vec<Finding> {
    let git_runner = git_for(isolated);
    let pass = Pass::default();
    let options = options(&[]);
    let config = isolated.file("saw.yml", b"{}\n").unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches: Switches::default() };
    let policy = resolve(&request).policy.unwrap();
    let every: Vec<_> = signatures.every_signature().into_iter().cloned().collect();
    let corroborators = || Corroborators::new(Box::new(|_| Ok(false)));
    let matchers = MatcherSet::new(vec![
        Box::new(ContentMatcher::new(corroborators())) as Box<dyn Matcher>,
        Box::new(GitHistoryMatcher::new(Box::new(analyze_delta), corroborators(), every, Limits::default())),
    ]);
    let home = isolated.sandbox().env().home();
    let planner = LocalPlanner::new(&git_runner, Some(&pass), home.clone(), &options);
    let plan = planner.resolve_local_targets(&[pattern(repo)]).unwrap();
    let scan = LocalScan {
        planner: &planner,
        options: &options,
        signatures,
        matchers: &matchers,
        allowlist: policy.allowlist(),
        home,
        git: Some(GitAccess { git: &git_runner, pass: Some(&pass), scratch: isolated.sandbox().scratch(), copies: None }),
        date_findings: false,
        deadline: Deadline::none(),
    };
    scan.scan(&plan.targets[0], "target").findings().to_vec()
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

    let signatures = signatures_from_text(SIGNATURES, "test").unwrap();
    let findings = scanned(&isolated, &repo, &signatures);

    let on_payload = |commit_payload: bool| -> BTreeSet<String> {
        findings
            .iter()
            .filter(|finding| finding.shown_path().ends_with("payload.js") && (finding.vector.as_deref() == Some("commit-payload")) == commit_payload)
            .map(|finding| finding.signature_id.clone())
            .collect()
    };
    assert_eq!(on_payload(false), BTreeSet::from(["crlf-payload".to_string()]), "{findings:?}");
    assert_eq!(on_payload(true), on_payload(false), "{findings:?}");
    let commits: Vec<_> = findings.iter().filter(|finding| finding.vector.as_deref() == Some("commit-payload")).map(|finding| finding.commit_sha.clone()).collect();
    assert_eq!(commits, vec![Some(wrote)]);
}

/// What a finding says of a signature: its id, severity and confidence.
fn graded(finding: &Finding) -> (String, Severity, Confidence) {
    (finding.signature_id.clone(), finding.severity, finding.confidence.clone())
}

#[test]
fn a_payload_a_past_commit_wrote_is_graded_as_the_tree_scan_grades_the_same_content() {
    let isolated = Isolated::new("commit-payload-grading").unwrap();
    let repo = isolated.folder("repo").unwrap();
    let files: [(&str, String); 2] = [(".gitignore", "node_modules/\ntemp_auto_push.bat\n".into()), ("index.js", format!("var _{}_ab12 = 1;\n", "$"))];
    git(&repo, &["init", "-q", "-b", "main"]);
    fs::write(repo.join("README.md"), "readme\n").unwrap();
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "start"]);
    for (name, text) in &files {
        fs::write(repo.join(name), text).unwrap();
    }
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "past"]);
    let past = git(&repo, &["rev-parse", "HEAD"]);
    git(&repo, &["rm", "-q", ".gitignore", "index.js"]);
    git(&repo, &["commit", "-q", "-m", "removed"]);
    for (name, text) in &files {
        fs::write(repo.join(name), text).unwrap();
    }
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "head"]);
    let signatures = load_signatures(None).unwrap();
    let findings = scanned(&isolated, &repo, &signatures);
    for (signature, severity) in [("gitignore-autopush-markers", Severity::Medium), ("loader-seed-var", Severity::Critical)] {
        let of = |commit_payload: bool| -> Vec<(String, Severity, Confidence)> {
            findings
                .iter()
                .filter(|finding| finding.signature_id == signature && (finding.vector.as_deref() == Some("commit-payload")) == commit_payload)
                .filter(|finding| !commit_payload || finding.commit_sha.as_deref() == Some(past.as_str()))
                .map(graded)
                .collect()
        };
        assert_eq!(of(false), vec![(signature.to_string(), severity, Confidence::Confirmed)], "{findings:?}");
        assert_eq!(of(true), of(false), "{findings:?}");
    }
}
