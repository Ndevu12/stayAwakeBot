//! Tests clearing a live checkout through the public interface, each in a sandbox of its own.

#[path = "../../saw-git/tests/support/mod.rs"]
mod support;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use saw_act::fix::{Checkout, checkout_of};
use saw_act::remediation::changes::GitignoreMarkers;
use saw_act::remediation::git_settings::SettingsRemoval;
use saw_act::remediation::live::{
    CheckoutChoices, CheckoutRead, CheckoutResult, CheckoutScan, LiveCheckout, LiveResult, clean_checkout, skipped_within, unread,
};
use saw_act::remediation::oracle::ContentJudge;
use saw_act::remediation::preserve::Checkout as LiveRepo;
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

/// Names each given path as confirmed.
struct NamedScan(Vec<SurrogateText>);

impl CheckoutScan for NamedScan {
    fn read(&self, _repo: &Path, within: Option<&SurrogateText>) -> CheckoutRead {
        let findings = if within.is_some() { Vec::new() } else { self.0.iter().map(confirmed).collect() };
        CheckoutRead { findings, ..CheckoutRead::default() }
    }
}

fn confirmed(path: &SurrogateText) -> Finding {
    let finding: Finding = serde_json::from_value(serde_json::json!({"signature_id": "payload", "category": "worm", "severity": "critical", "path": "",
        "description": "payload", "remediation": "remove-file", "confidence": "confirmed", "related_paths": [], "payload_paths": [],
        "refs": [], "composed_evidence": false, "advisory_only": false, "line": null, "evidence": null, "vector": null,
        "commit_sha": null, "fix_advice": null, "fixed_version": null, "dependency_state": null, "fix_command": null, "package": null,
        "package_name": null, "reference": null, "also_reads": []}))
    .unwrap();
    Finding { path: path.clone(), ..finding }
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
fn cleared(isolated: &Isolated, git: &Git, repo: &Path, scanned: Vec<&str>) -> CheckoutResult {
    cleared_paths(isolated, git, repo, scanned.into_iter().map(text).collect(), &|_| SettingsRemoval::default())
}

/// Clear the sandbox's checkout with the paths confirmed and the git settings taken out as given.
fn cleared_paths(
    isolated: &Isolated, git: &Git, repo: &Path, scanned: Vec<SurrogateText>, take_settings: &dyn Fn(&[Finding]) -> SettingsRemoval,
) -> CheckoutResult {
    cleared_by(isolated, git, repo, &NamedScan(scanned), &SampleJudge, take_settings)
}

/// Clear the sandbox's checkout with a scan and a judge of the test's own, nothing else taken out.
#[cfg(unix)]
fn cleared_with(isolated: &Isolated, git: &Git, repo: &Path, scan: &dyn CheckoutScan, judge: &dyn ContentJudge) -> CheckoutResult {
    cleared_by(isolated, git, repo, scan, judge, &|_| SettingsRemoval::default())
}

/// Clear the sandbox's checkout with a scan, a judge and the git settings taken out as given.
fn cleared_by(
    isolated: &Isolated, git: &Git, repo: &Path, scan: &dyn CheckoutScan, judge: &dyn ContentJudge, take_settings: &dyn Fn(&[Finding]) -> SettingsRemoval,
) -> CheckoutResult {
    let scratch = Scratch::new(isolated.folder("scratch").unwrap(), isolated.folder("scratch/kept").unwrap());
    let markers = GitignoreMarkers::new(&[]).unwrap();
    let exclude_dirs: BTreeSet<String> = ["node_modules".to_string()].into();
    let live = LiveCheckout {
        checkout: LiveRepo { git, repo, scratch: &scratch },
        scan,
        judge,
        markers: &markers,
        exclude_dirs: &exclude_dirs,
        max_file_bytes: 1_000_000,
        take_settings,
        restore_own_files: &|_| Vec::new(),
        remove_kept_copies: &|| (Vec::new(), Vec::new()),
        stamp: "2026-01-02-030405",
    };
    let done = clean_checkout(&live, &CheckoutChoices { remove_lockfiles: true, ..CheckoutChoices::default() });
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

#[cfg(unix)]
#[test]
fn a_file_removed_because_a_link_led_to_it_is_named() {
    let isolated = Isolated::new("live-linked").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    std::os::unix::fs::symlink(".git/hold/evil.js", repo.join("evil.js")).unwrap();
    run(&git, &repo, &["add", "-A"]);
    run(&git, &repo, &["commit", "-qm", "init"]);
    isolated.file("repo/.git/hold/evil.js", payload().as_bytes()).unwrap();
    let done = cleared(&isolated, &git, &repo, vec!["evil.js", ".git/hold/evil.js"]);
    assert_eq!(done.removed.led_to, [text(".git/hold/evil.js")]);
    assert_eq!(done.removed.removed.iter().collect::<BTreeSet<_>>(), [&text(".git/hold/evil.js"), &text("evil.js")].into());
    assert!(!repo.join(".git/hold/evil.js").exists() && !repo.join("evil.js").is_symlink());
    assert!(checkout_of(&done).1.notes.contains(&"removed, because a removed link led to it: .git/hold/evil.js".to_string()));
}

#[cfg(unix)]
#[test]
fn a_payload_behind_a_link_that_a_run_removes_at_its_own_place_leaves_the_checkout_clean() {
    let isolated = Isolated::new("live-linked-inside").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    isolated.file("repo/lib/evil.js", payload().as_bytes()).unwrap();
    run(&git, &repo, &["add", "-A"]);
    run(&git, &repo, &["commit", "-qm", "init"]);
    std::fs::rename(repo.join("lib"), repo.join("moved")).unwrap();
    std::os::unix::fs::symlink("moved", repo.join("lib")).unwrap();
    let left = cleared(&isolated, &git, &repo, Vec::new());
    assert_eq!((left.behind_a_link.clone(), checkout_of(&left).0), (vec![text("lib/evil.js")], Checkout::NotClean));
    let done = cleared(&isolated, &git, &repo, vec!["moved/evil.js"]);
    assert_eq!((done.behind_a_link.clone(), done.removed.removed.clone()), (Vec::new(), vec![text("moved/evil.js")]));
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
fn a_file_cleared_from_the_staged_changes_keeps_the_mark_you_gave_it_only_while_it_hides_nothing() {
    let on_disk = [("missing", None, Vec::new(), false), ("clean", Some("clean\n".to_string()), Vec::new(), true), ("own-lines", Some("my own\n".to_string()), Vec::new(), false), ("payload-left", Some(payload()), Vec::new(), false), ("payload-removed", Some(payload()), vec!["s.js"], false)];
    for ((mark, marked), (name, held, scanned, stays)) in [("--skip-worktree", "S s.js"), ("--assume-unchanged", "h s.js")].into_iter().flat_map(|mark| on_disk.clone().map(|held| (mark, held))) {
        let isolated = Isolated::new(&format!("live-staged{mark}-{name}")).unwrap();
        let git = git_in(&isolated);
        let repo = new_repo(&isolated, &git);
        isolated.file("repo/s.js", b"clean\n").unwrap();
        run(&git, &repo, &["add", "-A"]);
        run(&git, &repo, &["commit", "-qm", "init"]);
        isolated.file("repo/s.js", payload().as_bytes()).unwrap();
        run(&git, &repo, &["add", "s.js"]);
        run(&git, &repo, &["update-index", mark, "s.js"]);
        match held {
            Some(content) => std::fs::write(repo.join("s.js"), content).unwrap(),
            None => std::fs::remove_file(repo.join("s.js")).unwrap(),
        }
        let done = cleared(&isolated, &git, &repo, scanned);
        assert_eq!((done.unstaged.clone(), done.staged.clone()), (vec![text("s.js")], Vec::new()), "{mark} {name}");
        assert_eq!(run(&git, &repo, &["ls-files", "-v"]).trim(), if stays { marked } else { "H s.js" }, "{mark} {name}");
        assert_eq!(run(&git, &repo, &["diff", "--cached", "--name-only"]), "", "{mark} {name}");
        assert_eq!(run(&git, &repo, &["status", "--porcelain"]).is_empty(), stays, "{mark} {name}");
    }
}

#[test]
fn a_file_a_sparse_checkout_leaves_out_stays_out_when_its_staged_payload_goes() {
    let isolated = Isolated::new("live-staged-sparse").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    isolated.file("repo/near/a.txt", b"near\n").unwrap();
    isolated.file("repo/far/s.js", b"clean\n").unwrap();
    run(&git, &repo, &["add", "-A"]);
    run(&git, &repo, &["commit", "-qm", "init"]);
    run(&git, &repo, &["sparse-checkout", "set", "--cone", "near"]);
    let held = isolated.file("payload", payload().as_bytes()).unwrap();
    let object = run(&git, &repo, &["hash-object", "-w", &held.display().to_string()]);
    run(&git, &repo, &["update-index", "--cacheinfo", &format!("100644,{},far/s.js", object.trim())]);
    run(&git, &repo, &["update-index", "--skip-worktree", "far/s.js"]);
    let done = cleared(&isolated, &git, &repo, Vec::new());
    assert_eq!(done.unstaged, [text("far/s.js")]);
    assert_eq!(run(&git, &repo, &["ls-files", "-v", "far"]).trim(), "S far/s.js");
    assert_eq!(run(&git, &repo, &["status", "--porcelain"]), "");
}

#[test]
fn a_missing_file_a_sparse_checkout_wants_is_shown_as_deleted_when_its_staged_payload_goes() {
    let isolated = Isolated::new("live-staged-wanted").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    isolated.file("repo/near/s.js", b"clean\n").unwrap();
    isolated.file("repo/far/a.txt", b"far\n").unwrap();
    run(&git, &repo, &["add", "-A"]);
    run(&git, &repo, &["commit", "-qm", "init"]);
    run(&git, &repo, &["sparse-checkout", "set", "--cone", "near"]);
    isolated.file("repo/near/s.js", payload().as_bytes()).unwrap();
    run(&git, &repo, &["add", "near/s.js"]);
    run(&git, &repo, &["update-index", "--skip-worktree", "near/s.js"]);
    std::fs::remove_file(repo.join("near/s.js")).unwrap();
    assert_eq!(cleared(&isolated, &git, &repo, Vec::new()).unstaged, [text("near/s.js")]);
    assert_eq!(run(&git, &repo, &["status", "--porcelain"]).trim(), "D near/s.js");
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
fn a_path_that_cannot_be_acted_on_is_named_and_the_rest_is_still_cleaned() {
    let isolated = Isolated::new("live-cannot-act").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    isolated.file("repo/a.js", b"clean\n").unwrap();
    isolated.file("repo/evil.js", payload().as_bytes()).unwrap();
    run(&git, &repo, &["add", "-A"]);
    run(&git, &repo, &["commit", "-qm", "init"]);
    isolated.file("repo/a.js", b"clean\nedited\n").unwrap();
    let unreachable = SurrogateText::from_code_points(vec![0xD800, u32::from('.'), u32::from('j'), u32::from('s')]);
    let done = cleared_paths(&isolated, &git, &repo, vec![unreachable.clone(), text("evil.js")], &|_| SettingsRemoval::default());
    assert_eq!((done.removed.removed.clone(), done.removed.refused.clone()), (vec![text("evil.js")], vec![unreachable]));
    assert!(done.failure.contains("could not be cleaned"), "{}", done.failure);
    assert_eq!(done.kept.branch, "saw/uncommitted-2026-01-02-030405");
    assert_eq!(checkout_of(&done).0, Checkout::NotClean);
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

/// Confirms a file behind a linked folder, once the scan has changed where the link leads.
#[cfg(unix)]
struct SwappedAfterTheScan<'a>(&'a dyn Fn());

#[cfg(unix)]
impl CheckoutScan for SwappedAfterTheScan<'_> {
    fn read(&self, _repo: &Path, within: Option<&SurrogateText>) -> CheckoutRead {
        if within.is_some() {
            return CheckoutRead::default();
        }
        (self.0)();
        CheckoutRead { findings: vec![confirmed(&text(".vscode/tasks.json"))], ..CheckoutRead::default() }
    }
}

/// Confirms the payload sample, and changes the disk when it is first asked.
#[cfg(unix)]
struct SwappedWhenJudged<'a>(&'a dyn Fn());

#[cfg(unix)]
impl ContentJudge for SwappedWhenJudged<'_> {
    fn confirms(&self, content: &[u8], path: &str, is_symlink: bool) -> Option<String> {
        (self.0)();
        SampleJudge.confirms(content, path, is_symlink)
    }
}

#[cfg(unix)]
#[test]
fn a_linked_folder_swapped_for_one_outside_during_a_fix_loses_nothing() {
    for swapped_when_judged in [false, true] {
        let isolated = Isolated::new(&format!("live-linked-swapped-{swapped_when_judged}")).unwrap();
        let git = git_in(&isolated);
        let repo = new_repo(&isolated, &git);
        isolated.file("repo/tools/e/tasks.json", payload().as_bytes()).unwrap();
        std::os::unix::fs::symlink("tools/e", repo.join(".vscode")).unwrap();
        run(&git, &repo, &["add", "-A"]);
        run(&git, &repo, &["commit", "-qm", "init"]);
        let outside = isolated.file("mine/tasks.json", payload().as_bytes()).unwrap();
        let swap = || {
            let folder = repo.join(if swapped_when_judged { "tools/e" } else { ".vscode" });
            if !folder.is_symlink() || !swapped_when_judged {
                std::fs::rename(&folder, repo.join("before")).unwrap();
                std::os::unix::fs::symlink(outside.parent().unwrap(), &folder).unwrap();
            }
        };
        let still = || {};
        let (at_scan, at_judging): (&dyn Fn(), &dyn Fn()) = if swapped_when_judged { (&still, &swap) } else { (&swap, &still) };
        let done = cleared_with(&isolated, &git, &repo, &SwappedAfterTheScan(at_scan), &SwappedWhenJudged(at_judging));
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), payload());
        assert_eq!((done.removed.removed.clone(), checkout_of(&done).0), (Vec::new(), Checkout::NotClean), "{done:?}");
        assert!(!done.behind_a_link.is_empty(), "{done:?}");
    }
}
