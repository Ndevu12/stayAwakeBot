//! Tests clearing a live checkout through the public interface, each in a sandbox of its own.

#[path = "../../saw-git/tests/support/mod.rs"]
mod support;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use saw_act::remediation::changes::GitignoreMarkers;
use saw_act::remediation::git_settings::SettingsRemoval;
use saw_act::remediation::live::{
    CheckoutChoices, CheckoutRead, CheckoutResult, CheckoutScan, LiveCheckout, LiveResult, clean_checkout, skipped_within, unread,
};
use saw_act::remediation::oracle::ContentJudge;
use saw_act::remediation::preserve::Checkout;
use saw_git::{Folders, Git};
use saw_model::finding::Finding;
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// The start of the payload sample, written backwards and turned round at run time.
fn mark() -> String {
    "'=]'!'[labolg".chars().rev().collect::<String>()
}

/// The payload sample, put together at run time.
fn payload() -> String {
    format!("{}aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd29ybGQ';\n", mark())
}

/// Confirms content carrying the payload sample.
struct SampleJudge;

impl ContentJudge for SampleJudge {
    fn confirms(&self, content: &[u8], _path: &str, _is_symlink: bool) -> Option<String> {
        String::from_utf8_lossy(content).contains(&mark()).then(|| "payload".to_string())
    }
}

/// Names each top-level file the isolated sandbox wrote with the payload sample.
struct NamedScan(Vec<&'static str>);

impl CheckoutScan for NamedScan {
    fn read(&self, _repo: &Path, within: Option<&SurrogateText>) -> CheckoutRead {
        let findings = if within.is_some() { Vec::new() } else { self.0.iter().map(|path| confirmed(path)).collect() };
        CheckoutRead { findings, unread: false }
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

fn text(path: &str) -> SurrogateText {
    SurrogateText::from(path)
}

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

fn run(git: &Git, repo: &Path, args: &[&str]) -> String {
    support::fixture_git(&git.inherited, repo, args, &[])
}

fn new_repo(isolated: &Isolated, git: &Git) -> PathBuf {
    let repo = isolated.folder("repo").unwrap();
    run(git, &repo, &["init", "-q", "-b", "main"]);
    for (key, value) in [("user.name", "T"), ("user.email", "t@t.test"), ("commit.gpgsign", "false")] {
        run(git, &repo, &["config", key, value]);
    }
    repo
}

/// Clear the sandbox's checkout with the named payload files, nothing else taken out.
fn cleared(isolated: &Isolated, git: &Git, repo: &Path, scanned: Vec<&'static str>) -> CheckoutResult {
    let scratch = Scratch::new(isolated.folder("scratch").unwrap(), isolated.folder("scratch/kept").unwrap());
    let markers = GitignoreMarkers::new(&[]).unwrap();
    let exclude_dirs: BTreeSet<String> = ["node_modules".to_string()].into();
    let live = LiveCheckout {
        checkout: Checkout { git, repo, scratch: &scratch },
        scan: &NamedScan(scanned),
        judge: &SampleJudge,
        markers: &markers,
        exclude_dirs: &exclude_dirs,
        max_file_bytes: 1_000_000,
        take_settings: &|_: &[Finding]| SettingsRemoval::default(),
        remove_kept_copies: &|| (Vec::new(), Vec::new()),
        stamp: "2026-01-02-030405",
    };
    let done = clean_checkout(&live, &CheckoutChoices { remove_lockfiles: true, ..CheckoutChoices::default() }).unwrap();
    scratch.release();
    done
}

#[test]
fn a_committed_payload_is_removed_and_the_uncommitted_work_kept_on_a_branch() {
    let isolated = Isolated::new("live-removed").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    isolated.file("repo/a.js", b"clean\n").unwrap();
    isolated.file("repo/evil.js", payload().as_bytes()).unwrap();
    run(&git, &repo, &["add", "-A"]);
    run(&git, &repo, &["commit", "-qm", "init"]);
    isolated.file("repo/a.js", b"clean\nedited\n").unwrap();
    let done = cleared(&isolated, &git, &repo, vec!["evil.js"]);
    assert_eq!(done.removed.removed, [text("evil.js")]);
    assert_eq!(done.cleared, [text("evil.js")]);
    assert_eq!(done.kept.branch, "saw/uncommitted-2026-01-02-030405");
    assert!(done.complete() && done.infected());
    assert!(!repo.join("evil.js").exists());
}

#[test]
fn a_payload_only_the_index_holds_is_taken_out_of_the_staged_changes() {
    let isolated = Isolated::new("live-staged").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    isolated.file("repo/s.js", b"clean\n").unwrap();
    run(&git, &repo, &["add", "-A"]);
    run(&git, &repo, &["commit", "-qm", "init"]);
    isolated.file("repo/s.js", payload().as_bytes()).unwrap();
    run(&git, &repo, &["add", "s.js"]);
    isolated.file("repo/s.js", b"clean\n").unwrap();
    let done = cleared(&isolated, &git, &repo, Vec::new());
    assert_eq!((done.confirmed, done.unstaged.clone(), done.staged.clone()), (1, vec![text("s.js")], Vec::new()));
    assert_eq!(run(&git, &repo, &["status", "--porcelain"]), "");
}

#[test]
fn a_checkout_with_no_commit_keeps_its_installed_tree_and_says_why() {
    let isolated = Isolated::new("live-unborn").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    isolated.file("repo/evil.js", payload().as_bytes()).unwrap();
    let done = cleared(&isolated, &git, &repo, vec!["evil.js"]);
    assert_eq!(done.failure, "the installed tree was left, because your uncommitted work could not be held: this repository has no commit to branch from");
    assert_eq!(done.removed.removed, [text("evil.js")]);
    assert!(!done.complete());
}

#[test]
fn a_clean_checkout_is_left_alone() {
    let isolated = Isolated::new("live-clean").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    isolated.file("repo/a.js", b"clean\n").unwrap();
    run(&git, &repo, &["add", "-A"]);
    run(&git, &repo, &["commit", "-qm", "init"]);
    let done = cleared(&isolated, &git, &repo, Vec::new());
    assert_eq!(done, CheckoutResult::default());
}

#[test]
fn the_folders_a_scan_leaves_out_are_named_outermost_and_their_files_unread() {
    let isolated = Isolated::new("live-skipped").unwrap();
    let repo = isolated.folder("repo").unwrap();
    for file in ["repo/dist/a/dist/x.js", "repo/src/dist/y.js", "repo/node_modules/p/i.js", "repo/kept/dist/z.js"] {
        isolated.file(file, b"x\n").unwrap();
    }
    let names: BTreeSet<String> = ["dist", "node_modules"].map(String::from).into();
    assert_eq!(skipped_within(&repo, &names, &[text("kept")], &["node_modules"]), [text("dist"), text("src/dist")]);
    assert!(unread(&text("src/dist/y.js"), &names, &[]));
    assert!(!unread(&text("kept/dist/z.js"), &names, &[text("kept")]));
    assert!(!unread(&text("dist"), &names, &[]));
}

#[test]
fn a_live_result_names_what_is_unfinished() {
    let result = LiveResult { removed: vec![text("a")], unread: vec![text("b")], refused: vec![text("c")], ..LiveResult::default() };
    assert_eq!(result.named(), [text("a"), text("b"), text("c")]);
    assert_eq!(result.unfinished(), [text("b"), text("c")]);
    assert!(!result.complete());
}
