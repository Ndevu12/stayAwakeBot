//! Tests for the commits' payload check on a stored version holding CRLF line endings and NUL bytes.

#![cfg(unix)]

#[allow(dead_code)]
mod support {
    pub mod judged_scans;
    pub mod planner_folders;
    pub mod real_repositories;
}

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::time::Duration;

use saw_detect::obfuscation::analyze_delta;
use saw_detect::matchers::Matcher;
use saw_detect::matchers::content::{ContentMatcher, Corroborators};
use saw_detect::matchers::git_history::{GitHistoryMatcher, Limits};
use saw_detect::signatures::Signatures;
use saw_model::finding::{Confidence, Finding, Severity};
use saw_engine::examiner::local::GitAccess;
use saw_engine::examiner::matchers::MatcherSet;
use saw_engine::planner::LocalPlanner;
use saw_engine::policy::{Policy, PolicyRequest, Switches, packaged_signatures, resolve};
use saw_engine::judge::Judgement;
use saw_engine::policy::ScanOptions;
use saw_engine::scan::LocalScan;
use saw_model::judgement::GapKind;
use saw_git::{Pass, real_git};
use saw_platform::deadline::Deadline;
use saw_platform::programs::{Asker, FolderAsker};
use saw_platform::sandbox::Isolated;
use support::judged_scans::loader_line;
use support::planner_folders::{git_for, options, pattern};

/// The signatures: a payload whose pattern holds a CRLF line ending, and the evil-merge signature the commits' check needs.
const SIGNATURES: &str = r#"signatures:
  - {id: crlf-payload, category: c, severity: critical, matcher: content, description: d, confidence: confirmed, pattern: "first\\r\\nsecond"}
  - {id: evil-merge-payload, category: evil-merge, severity: critical, matcher: git-history, confidence: confirmed, kind: evil-merge, description: d, remediation: report}
"#;

/// The payload's bytes with CRLF line endings and a NUL byte inside its first word.
const WRITTEN: &[u8] = b"// lead\r\nfir\0st\r\nsecond\r\n";

/// What the sandbox's git writes when run in a repository with no system or global config, fed the input given.
fn git_fed(isolated: &Isolated, repo: &Path, args: &[&str], input: Option<Vec<u8>>) -> String {
    let inherited = isolated.sandbox().env().os_variables();
    let mut environment: BTreeMap<OsString, OsString> = inherited.clone();
    environment.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
    environment.insert("GIT_CONFIG_GLOBAL".into(), "/dev/null".into());
    let asker = FolderAsker { folder: repo.to_path_buf(), environment, input, timeout: Duration::from_secs(120) };
    let program = real_git(inherited).expect("a git on the sandbox's PATH").display().to_string();
    let settings = ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", "-c", "core.hooksPath=/dev/null"];
    let argv: Vec<String> = std::iter::once(program).chain(settings.iter().chain(args).map(|arg| arg.to_string())).collect();
    let out = asker.ask(&argv).expect("git ran and finished in time");
    assert!(out.code == Some(0), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn git(isolated: &Isolated, repo: &Path, args: &[&str]) -> String {
    git_fed(isolated, repo, args, None)
}

/// The policy of a config naming a signatures file holding the text given, its signatures only those.
fn signatures_policy(isolated: &Isolated, text: &str) -> Policy {
    isolated.file("signatures.yml", text.as_bytes()).unwrap();
    let config = isolated.file("signatures-saw.yml", b"settings:\n  signatures_path: signatures.yml\n").unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches: Switches::default() };
    resolve(&request).policy.unwrap()
}

/// The judgement of a scan of a repository, its history read when asked, held to the signatures given.
fn scanned(isolated: &Isolated, repo: &Path, signatures: &Signatures, history: bool, deadline: Deadline) -> Judgement {
    scanned_within(isolated, repo, signatures, history, deadline, Limits::default())
}

/// The judgement of a scan of a repository, the history matcher held to the limits given.
fn scanned_within(isolated: &Isolated, repo: &Path, signatures: &Signatures, history: bool, deadline: Deadline, limits: Limits) -> Judgement {
    let git_runner = git_for(isolated);
    let pass = Pass::default();
    let options = ScanOptions { history, ..options(&[]) };
    let config = isolated.file("saw.yml", b"{}\n").unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches: Switches::default() };
    let policy = resolve(&request).policy.unwrap();
    let every: Vec<_> = signatures.every_signature().into_iter().cloned().collect();
    let corroborators = || Corroborators::new(Box::new(|_| Ok(false)));
    let matchers = MatcherSet::new(vec![
        Box::new(ContentMatcher::new(corroborators())) as Box<dyn Matcher>,
        Box::new(GitHistoryMatcher::new(Box::new(analyze_delta), corroborators(), every, limits)),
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
        deadline,
    };
    scan.scan(&plan.targets[0], &"target".into())
}

#[test]
fn a_written_version_with_crlf_and_nul_bytes_is_judged_as_the_tree_scan_judges_its_bytes() {
    let isolated = Isolated::new("commit-payload-reading").unwrap();
    let repo = isolated.folder("repo").unwrap();
    git(&isolated, &repo, &["init", "-q", "-b", "main"]);
    fs::write(repo.join("payload.js"), b"first second\r\n").unwrap();
    git(&isolated, &repo, &["add", "payload.js"]);
    git(&isolated, &repo, &["commit", "-q", "-m", "clean"]);
    fs::write(repo.join("payload.js"), WRITTEN).unwrap();
    git(&isolated, &repo, &["add", "payload.js"]);
    git(&isolated, &repo, &["commit", "-q", "-m", "payload"]);
    let wrote = git(&isolated, &repo, &["rev-parse", "HEAD"]);

    let named = signatures_policy(&isolated, SIGNATURES);
    let findings = scanned(&isolated, &repo, named.signatures(), true, Deadline::none()).findings().to_vec();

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
    (finding.signature_id.clone(), finding.severity, finding.confidence)
}

#[test]
fn a_payload_a_past_commit_wrote_is_graded_as_the_tree_scan_grades_the_same_content() {
    let isolated = Isolated::new("commit-payload-grading").unwrap();
    let repo = isolated.folder("repo").unwrap();
    let files: [(&str, String); 2] = [(".gitignore", "node_modules/\ntemp_auto_push.bat\n".into()), ("index.js", format!("var _{}_ab12 = 1;\n", "$"))];
    git(&isolated, &repo, &["init", "-q", "-b", "main"]);
    fs::write(repo.join("README.md"), "readme\n").unwrap();
    git(&isolated, &repo, &["add", "-A"]);
    git(&isolated, &repo, &["commit", "-q", "-m", "start"]);
    for (name, text) in &files {
        fs::write(repo.join(name), text).unwrap();
    }
    git(&isolated, &repo, &["add", "-A"]);
    git(&isolated, &repo, &["commit", "-q", "-m", "past"]);
    let past = git(&isolated, &repo, &["rev-parse", "HEAD"]);
    git(&isolated, &repo, &["rm", "-q", ".gitignore", "index.js"]);
    git(&isolated, &repo, &["commit", "-q", "-m", "removed"]);
    for (name, text) in &files {
        fs::write(repo.join(name), text).unwrap();
    }
    git(&isolated, &repo, &["add", "-A"]);
    git(&isolated, &repo, &["commit", "-q", "-m", "head"]);
    let signatures = packaged_signatures().unwrap();
    let findings = scanned(&isolated, &repo, &signatures, true, Deadline::none()).findings().to_vec();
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

/// Write a history of commits, each changing every one of a number of padding files, with git's fast import.
fn padded(isolated: &Isolated, repo: &Path, commits: usize, files: usize) {
    let mut stream = String::new();
    for commit in 1..=commits {
        stream.push_str(&format!("commit refs/heads/main\nmark :{commit}\ncommitter t <t@t> {commit} +0000\ndata 3\npad\n"));
        if commit > 1 {
            stream.push_str(&format!("from :{}\n", commit - 1));
        }
        for file in 0..files {
            let text = format!("var pad_{commit}_{file} = {commit};\n");
            stream.push_str(&format!("M 100644 inline pad/f{file}.js\ndata {}\n{text}\n", text.len()));
        }
    }
    git_fed(isolated, repo, &["fast-import", "--quiet"], Some(stream.into_bytes()));
    git(isolated, repo, &["reset", "-q", "--hard", "main"]);
}

#[test]
fn a_payload_only_history_holds_is_named_on_its_commit_only_when_the_scan_reads_history() {
    let isolated = Isolated::new("commit-payload-plain").unwrap();
    let repo = isolated.folder("repo").unwrap();
    git(&isolated, &repo, &["init", "-q", "-b", "main"]);
    fs::write(repo.join(".gitignore"), "node_modules/\ntemp_auto_push.bat\n").unwrap();
    git(&isolated, &repo, &["add", "-A"]);
    git(&isolated, &repo, &["commit", "-q", "-m", "past"]);
    git(&isolated, &repo, &["rm", "-q", ".gitignore"]);
    git(&isolated, &repo, &["commit", "-q", "--allow-empty", "-m", "removed"]);
    let signatures = packaged_signatures().unwrap();
    let plain = scanned(&isolated, &repo, &signatures, false, Deadline::none());
    assert!(plain.findings().iter().all(|finding| finding.vector.as_deref() != Some("commit-payload")), "{:?}", plain.findings());
    let with_history = scanned(&isolated, &repo, &signatures, true, Deadline::none());
    assert!(with_history.findings().iter().any(|finding| finding.vector.as_deref() == Some("commit-payload")), "{:?}", with_history.findings());
}

#[test]
fn a_deadline_reached_in_a_long_history_keeps_the_tree_finding_and_says_the_target_did_not_finish() {
    let isolated = Isolated::new("commit-payload-deadline").unwrap();
    let repo = isolated.folder("repo").unwrap();
    git(&isolated, &repo, &["init", "-q", "-b", "main"]);
    padded(&isolated, &repo, 40, 60);
    fs::write(repo.join(".gitignore"), "node_modules/\ntemp_auto_push.bat\n").unwrap();
    git(&isolated, &repo, &["add", "-A"]);
    git(&isolated, &repo, &["commit", "-q", "-m", "markers"]);
    let signatures = packaged_signatures().unwrap();
    let out_of_time = |judged: &Judgement| judged.coverage().gaps.iter().any(|gap| gap.kind == GapKind::OutOfTime);
    let marked = |judged: &Judgement| judged.findings().iter().any(|finding| finding.signature_id == "gitignore-autopush-markers" && finding.vector.as_deref() != Some("commit-payload"));
    let plain = scanned(&isolated, &repo, &signatures, false, Deadline::after_seconds(4.0));
    assert!(marked(&plain) && !out_of_time(&plain), "{:?} {:?}", plain.findings(), plain.coverage());
    let with_history = scanned(&isolated, &repo, &signatures, true, Deadline::after_seconds(4.0));
    assert!(marked(&with_history) && out_of_time(&with_history), "{:?} {:?}", with_history.findings(), with_history.coverage());
}

#[test]
fn a_deadline_reached_in_the_commits_check_keeps_the_stored_payload_the_history_reading_named() {
    let isolated = Isolated::new("commit-payload-stored-first").unwrap();
    let repo = isolated.folder("repo").unwrap();
    git(&isolated, &repo, &["init", "-q", "-b", "main"]);
    padded(&isolated, &repo, 300, 10);
    fs::create_dir(repo.join("x")).unwrap();
    fs::write(repo.join("x/.gitignore"), "node_modules/\ntemp_auto_push.bat\n").unwrap();
    git(&isolated, &repo, &["add", "-A"]);
    git(&isolated, &repo, &["commit", "-q", "-m", "payload"]);
    git(&isolated, &repo, &["rm", "-q", "x/.gitignore"]);
    git(&isolated, &repo, &["commit", "-q", "-m", "removed"]);
    let signatures = packaged_signatures().unwrap();
    let (mut too_short, mut too_long, mut seconds) = (0.0_f64, f64::INFINITY, 6.0_f64);
    for _ in 0..8 {
        let judged = scanned(&isolated, &repo, &signatures, true, Deadline::after_seconds(seconds));
        let out_of_time = judged.coverage().gaps.iter().any(|gap| gap.kind == GapKind::OutOfTime);
        let history_named_it = judged.notes().iter().any(|note| note.with_surrogates_replaced().contains("x/.gitignore"));
        if out_of_time && history_named_it {
            assert!(judged.stored_payload().is_some_and(|line| line.contains("x/.gitignore")), "{:?} {:?}", judged.stored_payload(), judged.notes());
            return;
        }
        if out_of_time {
            too_short = seconds;
        } else {
            too_long = seconds;
        }
        seconds = if too_long.is_finite() { (too_short + too_long) / 2.0 } else { seconds * 2.0 };
    }
    panic!("no deadline from {too_short}s to {too_long}s came inside the commits' check");
}

#[test]
fn a_payload_a_merge_adds_is_confirmed_when_its_parents_changed_more_files_than_one_read_takes() {
    let isolated = Isolated::new("merge-payload-large").unwrap();
    let repo = isolated.folder("repo").unwrap();
    git(&isolated, &repo, &["init", "-q", "-b", "main"]);
    fs::write(repo.join("README"), "base\n").unwrap();
    git(&isolated, &repo, &["add", "-A"]);
    git(&isolated, &repo, &["commit", "-q", "-m", "base"]);
    git(&isolated, &repo, &["checkout", "-q", "-b", "feature"]);
    fs::create_dir_all(repo.join("files")).unwrap();
    for file in 0..5 {
        fs::write(repo.join(format!("files/f{file}.js")), format!("export const v{file} = {file};\n")).unwrap();
    }
    git(&isolated, &repo, &["add", "-A"]);
    git(&isolated, &repo, &["commit", "-q", "-m", "files"]);
    git(&isolated, &repo, &["checkout", "-q", "main"]);
    fs::write(repo.join("README2"), "more\n").unwrap();
    git(&isolated, &repo, &["add", "-A"]);
    git(&isolated, &repo, &["commit", "-q", "-m", "main"]);
    git(&isolated, &repo, &["merge", "-q", "--no-ff", "--no-commit", "feature"]);
    fs::write(repo.join("c.js"), loader_line()).unwrap();
    git(&isolated, &repo, &["add", "-A"]);
    git(&isolated, &repo, &["commit", "-q", "-m", "merge"]);
    git(&isolated, &repo, &["rm", "-q", "c.js"]);
    git(&isolated, &repo, &["commit", "-q", "-m", "removed"]);
    let signatures = packaged_signatures().unwrap();
    for limits in [Limits::default(), Limits { parent_files: 3, ..Limits::default() }] {
        let files = limits.parent_files;
        let judged = scanned_within(&isolated, &repo, &signatures, false, Deadline::none(), limits);
        let merge = judged.findings().iter().find(|finding| finding.signature_id.starts_with("evil-merge")).map(graded);
        assert_eq!(merge.map(|(id, _, confidence)| (id, confidence)), Some(("evil-merge-payload".to_string(), Confidence::Confirmed)), "one read takes {files} files: {:?}", judged.findings());
        let evidence = merge_evidence(&judged);
        let parents_read = !format!("{:?}", judged.coverage().gaps).contains("could not be read");
        assert_eq!((evidence.contains("neither parent held at that path"), parents_read), (files == 3, files != 3), "one read takes {files} files: {evidence} {:?}", judged.coverage());
    }
}

#[test]
fn a_payload_a_merge_copies_from_a_file_a_parent_wrote_is_not_put_on_the_merge_when_the_parents_are_read() {
    let isolated = Isolated::new("merge-payload-copied").unwrap();
    let repo = isolated.folder("repo").unwrap();
    git(&isolated, &repo, &["init", "-q", "-b", "main"]);
    fs::write(repo.join("README"), "base\n").unwrap();
    git(&isolated, &repo, &["add", "-A"]);
    git(&isolated, &repo, &["commit", "-q", "-m", "base"]);
    git(&isolated, &repo, &["checkout", "-q", "-b", "feature"]);
    fs::create_dir_all(repo.join("files")).unwrap();
    for file in 0..5 {
        fs::write(repo.join(format!("files/f{file}.js")), format!("export const v{file} = {file};\n")).unwrap();
    }
    fs::write(repo.join("files/held.js"), loader_line()).unwrap();
    git(&isolated, &repo, &["add", "-A"]);
    git(&isolated, &repo, &["commit", "-q", "-m", "files"]);
    git(&isolated, &repo, &["checkout", "-q", "main"]);
    fs::write(repo.join("README2"), "more\n").unwrap();
    git(&isolated, &repo, &["add", "-A"]);
    git(&isolated, &repo, &["commit", "-q", "-m", "main"]);
    git(&isolated, &repo, &["merge", "-q", "--no-ff", "--no-commit", "feature"]);
    fs::write(repo.join("c.js"), loader_line()).unwrap();
    git(&isolated, &repo, &["add", "-A"]);
    git(&isolated, &repo, &["commit", "-q", "-m", "merge"]);
    let signatures = packaged_signatures().unwrap();
    let read_whole = scanned_within(&isolated, &repo, &signatures, false, Deadline::none(), Limits::default());
    let put_on_the_merge = read_whole.findings().iter().any(|finding| finding.signature_id == "evil-merge-payload");
    assert!(!put_on_the_merge, "{:?}", read_whole.findings());
    let cut_short = scanned_within(&isolated, &repo, &signatures, false, Deadline::none(), Limits { parent_files: 3, ..Limits::default() });
    assert!(merge_evidence(&cut_short).contains("neither parent held at that path"), "{:?}", cut_short.findings());
    assert!(format!("{:?}", cut_short.coverage().gaps).contains("could not be read"), "{:?}", cut_short.coverage());
}

/// Give the evidence of the merge's payload finding in a judgement, empty when there is none.
fn merge_evidence(judged: &Judgement) -> String {
    let finding = judged.findings().iter().find(|finding| finding.signature_id == "evil-merge-payload");
    finding.and_then(|finding| finding.evidence.as_ref()).map(|evidence| evidence.with_surrogates_replaced()).unwrap_or_default()
}
