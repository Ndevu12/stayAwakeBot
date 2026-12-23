//! Tests what `saw fix amend` finds in past commits, through the public interface, each in a sandbox of its own.

#[path = "../../saw-git/tests/support/mod.rs"]
mod support;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use saw_act::amend::history::{
    HistoryPayloads, Placing, Reading, VersionScan, VersionsScanned, branches_carrying_any, partly_read_reasons, read_past_commits, reached_from, rewrite_boundary,
};
use saw_act::remediation::changes::GitignoreMarkers;
use saw_act::remediation::oracle::ContentJudge;
use saw_git::history::{GitHistory, GitRepo};
use saw_git::pushed::Introduced;
use saw_git::{Folders, Git};
use saw_model::finding::Finding;
use saw_model::fix_report::cause::Cause;
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// The start of the payload sample, written backwards and turned round at run time.
fn mark() -> String {
    "'=]'!'[labolg".chars().rev().collect::<String>()
}

fn payload(name: &str) -> String {
    format!("{}{name}aGVsbG8gd29ybGQ';\n", mark())
}

/// Confirms each version whose blob carries the payload sample.
struct SampleScan<'a>(&'a GitRepo<'a>);

impl VersionScan for SampleScan<'_> {
    fn scan(&self, _repo: &Path, _display: &str, versions: &[Introduced]) -> VersionsScanned {
        let mut scanned = VersionsScanned::default();
        for (at, version) in versions.iter().enumerate() {
            if self.0.blob_bytes(&version.oid).is_some_and(|bytes| String::from_utf8_lossy(&bytes).contains(&mark())) {
                scanned.findings.push((confirmed(&version.path.with_surrogates_replaced()), Some(at)));
            }
        }
        scanned
    }
}

struct SampleJudge;

impl ContentJudge for SampleJudge {
    fn confirms(&self, content: &[u8], _path: &str, _is_symlink: bool) -> Option<String> {
        String::from_utf8_lossy(content).contains(&mark()).then(|| "payload".to_string())
    }
}

fn confirmed(path: &str) -> Finding {
    serde_json::from_value(serde_json::json!({"signature_id": "payload", "category": "worm", "severity": "critical", "path": path,
        "description": "payload", "remediation": "remove-file", "confidence": "confirmed", "related_paths": [], "payload_paths": [],
        "refs": [], "composed_evidence": false, "advisory_only": false, "line": null, "evidence": null, "vector": null,
        "commit_sha": null, "fix_advice": null, "fixed_version": null, "dependency_state": null, "fix_command": null, "package": null,
        "package_name": null, "reference": null, "also_reads": []}))
    .unwrap()
}

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

fn run(git: &Git, repo: &Path, args: &[&str]) -> String {
    support::fixture_git(&git.inherited, repo, args, &[]).trim().to_string()
}

fn new_repo(isolated: &Isolated, git: &Git) -> PathBuf {
    let repo = isolated.folder("repo").unwrap();
    run(git, &repo, &["init", "-q", "-b", "main"]);
    for (key, value) in [("user.name", "T"), ("user.email", "t@t.test"), ("commit.gpgsign", "false")] {
        run(git, &repo, &["config", key, value]);
    }
    repo
}

fn commit(git: &Git, repo: &Path, name: &str, files: &[(&str, &str)], gone: &[&str]) -> String {
    for (path, text) in files {
        std::fs::write(repo.join(path), text).unwrap();
    }
    for path in gone {
        std::fs::remove_file(repo.join(path)).unwrap();
    }
    run(git, repo, &["add", "-A"]);
    run(git, repo, &["commit", "-qm", name]);
    run(git, repo, &["rev-parse", "HEAD"])
}

/// What reading the past commits found: versions taken out, versions left by hand, what went unread and what only other refs reach.
struct Found {
    take_out: std::collections::BTreeMap<(SurrogateText, String), BTreeSet<String>>,
    manual: Vec<String>,
    unread: Vec<String>,
    on_other_refs: BTreeSet<String>,
}

fn past_findings(isolated: &Isolated, git: &Git, repo: &Path) -> Found {
    let objects = GitRepo::new(repo, git, None);
    let scan = SampleScan(&objects);
    let merges = GitHistory::new(repo, git, None, isolated.sandbox().scratch());
    let reading = Reading { git, repo, objects: &objects, merges: &merges, display: "repo", scan: &scan };
    let markers = GitignoreMarkers::new(&[]).unwrap();
    let placing = Placing { signatures: &[], gitignore_markers: &markers, judge: &SampleJudge };
    let mut out = HistoryPayloads::default();
    read_past_commits(&reading, &placing, &|_: &SurrogateText, _: &str| false, &BTreeSet::new(), &mut out);
    Found { take_out: out.take_out, manual: out.manual, unread: out.unread, on_other_refs: out.on_other_refs }
}

#[test]
fn a_payload_in_a_past_commit_only_is_taken_out_whole() {
    let isolated = Isolated::new("amend-past-only").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    commit(&git, &repo, "A", &[("readme.md", "hello\n")], &[]);
    let added = commit(&git, &repo, "B", &[("evil.txt", &payload("past"))], &[]);
    commit(&git, &repo, "C", &[], &["evil.txt"]);
    let out = past_findings(&isolated, &git, &repo);
    let blob = run(&git, &repo, &["rev-parse", &format!("{added}:evil.txt")]);
    let key = (SurrogateText::from("evil.txt"), blob);
    assert_eq!(out.take_out.get(&key), Some(&BTreeSet::from([added])));
    assert!(out.manual.is_empty() && out.unread.is_empty() && out.on_other_refs.is_empty());
}

#[test]
fn a_payload_the_checkout_still_holds_is_left_for_recovery_by_hand() {
    let isolated = Isolated::new("amend-held").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    let added = commit(&git, &repo, "A", &[("held.txt", &payload("held"))], &[]);
    let out = past_findings(&isolated, &git, &repo);
    assert_eq!(out.manual, vec![format!("held.txt in {}", &added[..12])]);
    assert!(out.take_out.is_empty());
}

#[test]
fn a_payload_only_a_tag_reaches_is_recorded_on_other_refs() {
    let isolated = Isolated::new("amend-tag-only").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    commit(&git, &repo, "A", &[("readme.md", "hello\n")], &[]);
    run(&git, &repo, &["checkout", "-q", "-b", "gone"]);
    let tagged = commit(&git, &repo, "T", &[("tagged.txt", &payload("tagged"))], &[]);
    run(&git, &repo, &["tag", "t1"]);
    run(&git, &repo, &["checkout", "-q", "main"]);
    run(&git, &repo, &["branch", "-D", "gone"]);
    let out = past_findings(&isolated, &git, &repo);
    assert_eq!(out.on_other_refs, BTreeSet::from([run(&git, &repo, &["rev-parse", &format!("{tagged}:tagged.txt")])]));
    assert!(out.take_out.is_empty());
}

#[test]
fn every_branch_reaching_an_infected_commit_is_named_once() {
    let isolated = Isolated::new("amend-carrying").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    let infected = commit(&git, &repo, "A", &[("evil.txt", &payload("past"))], &[]);
    run(&git, &repo, &["branch", "feature"]);
    let tip = commit(&git, &repo, "B", &[("readme.md", "two\n")], &[]);
    let objects = GitRepo::new(&repo, &git, None);
    let scan = SampleScan(&objects);
    let merges = GitHistory::new(&repo, &git, None, isolated.sandbox().scratch());
    let reading = Reading { git: &git, repo: &repo, objects: &objects, merges: &merges, display: "repo", scan: &scan };
    let mut heads = branches_carrying_any(&reading, &[infected.clone(), infected.clone()]).unwrap();
    heads.sort();
    assert_eq!(heads, vec![("feature".to_string(), infected.clone(), infected), ("main".to_string(), tip.clone(), tip)]);
}

#[test]
fn the_rewrite_boundary_and_reach_follow_the_graph() {
    let _isolated = Isolated::new("amend-graph").unwrap();
    let graph = vec![("c".to_string(), vec!["b".to_string()]), ("b".to_string(), vec!["a".to_string()]), ("m".to_string(), vec!["c".to_string(), "s".to_string()])];
    assert_eq!(rewrite_boundary(&graph), vec!["a".to_string()]);
    assert_eq!(reached_from(&graph, &["c".to_string(), "absent".to_string()]), BTreeSet::from(["c".to_string(), "b".to_string(), "a".to_string()]));
}

#[test]
fn versions_read_in_part_are_split_into_review_and_notes() {
    let _isolated = Isolated::new("amend-partly").unwrap();
    let partly = BTreeSet::from(["a.bin".to_string(), "b.js".to_string(), "run".to_string()]);
    let reasons = partly_read_reasons(&partly, &BTreeSet::from(["run".to_string()]), &BTreeSet::new(), 2);
    let causes: Vec<(Cause, String, String)> = reasons.into_iter().map(|reason| (reason.cause, reason.detail, reason.subjects)).collect();
    assert_eq!(
        causes,
        vec![
            (Cause::SubmodulesNotRead, "2".to_string(), String::new()),
            (Cause::HistoryPartlyRead, "2".to_string(), "b.js, run".to_string()),
            (Cause::LargeFilesNotReadInFull, "1".to_string(), "a.bin".to_string()),
        ]
    );
}
