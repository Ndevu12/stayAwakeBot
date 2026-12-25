//! Tests reading a delivery's history and saving the uncommitted work through the public interface.

#[path = "../../saw-git/tests/support/mod.rs"]
mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use saw_act::remediation::delivery::{brought_by, first_carriers, merge_that_alone_brought, sweep_merges};
use saw_act::remediation::preserve::{Checkout, MAX_SAVED_BYTES, Named, preserve};
use saw_git::history::GitRepo;
use saw_git::{Folders, Git};
use saw_model::finding::Finding;
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders {
        empty_hooks: isolated.folder("saw/hooks").unwrap(),
        neutral: isolated.folder("saw/neutral/dir").unwrap(),
    };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

fn run(git: &Git, repo: &Path, args: &[&str]) -> String {
    support::fixture_git(&git.inherited, repo, args, &[])
}

fn commit_all(git: &Git, repo: &Path, message: &str) -> String {
    run(git, repo, &["add", "-A"]);
    run(git, repo, &["commit", "-qm", message]);
    run(git, repo, &["rev-parse", "HEAD"])
}

fn new_repo(isolated: &Isolated, git: &Git) -> PathBuf {
    let repo = isolated.folder("repo").unwrap();
    run(git, &repo, &["init", "-q", "-b", "main"]);
    for (key, value) in [
        ("user.name", "T"),
        ("user.email", "t@t.test"),
        ("commit.gpgsign", "false"),
    ] {
        run(git, &repo, &["config", key, value]);
    }
    isolated.file("repo/README.md", b"readme\n").unwrap();
    repo
}

fn text(path: &str) -> SurrogateText {
    SurrogateText::from(path)
}

#[test]
fn a_delivery_is_read_for_what_it_added_and_what_it_first_carries() {
    let isolated = Isolated::new("delivery-brought").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    let first = commit_all(&git, &repo, "init");
    isolated.file("repo/kit/payload.js", b"PAYLOAD\n").unwrap();
    isolated.file("repo/README.md", b"readme\nmore\n").unwrap();
    let delivered = commit_all(&git, &repo, "deliver");
    let asked = GitRepo::new(&repo, &git, None);
    let root = brought_by(&asked, &first).unwrap();
    assert!(
        root.parentless
            && root
                .added
                .iter()
                .map(|(path, _)| path.clone())
                .eq([text("README.md")])
    );
    let brought = brought_by(&asked, &delivered).unwrap();
    assert_eq!(
        brought
            .added
            .iter()
            .map(|(path, _)| path.clone())
            .collect::<Vec<_>>(),
        [text("kit/payload.js")]
    );
    assert_eq!(brought.changed, [text("README.md")]);
    let carriers = BTreeMap::from([(text("kit/payload.js"), vec![delivered.clone()])]);
    assert_eq!(
        first_carriers(&asked, &carriers).unwrap(),
        [(delivered, vec![text("kit/payload.js")])]
    );
}

#[test]
fn an_evil_merge_gives_up_the_folder_it_brought_whole() {
    let isolated = Isolated::new("delivery-merge").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    commit_all(&git, &repo, "init");
    run(&git, &repo, &["checkout", "-q", "-b", "side"]);
    isolated.file("repo/side.js", b"side\n").unwrap();
    commit_all(&git, &repo, "side");
    run(&git, &repo, &["checkout", "-q", "main"]);
    run(
        &git,
        &repo,
        &["merge", "--no-ff", "--no-commit", "-q", "side"],
    );
    isolated
        .file("repo/drop/x/payload.js", b"PAYLOAD\n")
        .unwrap();
    isolated.file("repo/drop/y.js", b"y\n").unwrap();
    let merge = commit_all(&git, &repo, "merge");
    let finding: Finding = serde_json::from_value(serde_json::json!({"signature_id": "x", "category": "c", "severity": "high", "path": "",
        "description": "", "remediation": "manual", "confidence": "confirmed", "related_paths": ["drop/x/payload.js", "drop/y.js", "side.js"],
        "payload_paths": ["drop/x/payload.js"], "commit_sha": merge, "refs": [], "composed_evidence": false, "advisory_only": false, "also_reads": []}))
    .unwrap();
    let sweeps = sweep_merges(&GitRepo::new(&repo, &git, None), &[finding]);
    assert_eq!(
        sweeps.swept,
        [(
            merge.clone(),
            vec![text("drop/x/payload.js"), text("drop/y.js")]
        )]
    );
    assert_eq!(sweeps.payload, [(merge, vec![text("drop/x/payload.js")])]);
    assert!(sweeps.failed.is_empty() && sweeps.left_to_ask.is_empty());
}

#[test]
fn a_merge_alone_brought_only_a_file_nothing_else_in_the_history_held() {
    let isolated = Isolated::new("delivery-merge-alone").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    let commit = |message: &str, files: &[(&str, &str)]| {
        files.iter().for_each(|(path, content)| drop(isolated.file(&format!("repo/{path}"), content.as_bytes()).unwrap()));
        commit_all(&git, &repo, message)
    };
    commit("init", &[("web/named.txt", "earlier\n"), ("web/same.txt", "same\n"), ("web/Cased.TXT", "earlier\n"), ("folder.txt/inside", "a folder first\n")]);
    run(&git, &repo, &["checkout", "-q", "-b", "side"]);
    commit("side", &[("side.txt", "side\n")]);
    run(&git, &repo, &["checkout", "-q", "main"]);
    let before = commit("main", &[("main.txt", "main\n")]);
    run(&git, &repo, &["merge", "-q", "--no-commit", "side"]);
    std::fs::remove_dir_all(repo.join("folder.txt")).unwrap();
    let brought = ["alone.txt", "folder.txt", "edited.txt", "again.txt", "moved.txt", "other-branch.txt", "stashed.txt"].map(|path| (path, path));
    let merge = commit("merge side", &[&brought[..], &[("app/named.txt", "new\n"), ("app/cased.txt", "new\n"), ("app/copy.txt", "same\n")]].concat());
    run(&git, &repo, &["mv", "moved.txt", "elsewhere.txt"]);
    run(&git, &repo, &["rm", "-q", "again.txt"]);
    commit("later", &[("edited.txt", "edited, then more\n")]);
    let ordinary = commit("back", &[("again.txt", "again.txt"), ("ordinary.txt", "ordinary\n")]);
    run(&git, &repo, &["checkout", "-q", "-b", "other", &before]);
    commit("on another branch", &[("other-branch.txt", "other-branch.txt")]);
    isolated.file("repo/stashed.txt", b"kept aside").unwrap();
    run(&git, &repo, &["add", "stashed.txt"]);
    run(&git, &repo, &["stash", "push", "-q"]);
    run(&git, &repo, &["checkout", "-q", "main"]);
    run(&git, &repo, &["merge", "-q", "--no-ff", "-m", "merge other", "other"]);
    let objects = GitRepo::new(&repo, &git, None);
    let brought_by = |commit: &str, path: &str| merge_that_alone_brought(&objects, &text(path), &run(&git, &repo, &["rev-parse", &format!("{commit}:{path}")])).unwrap();
    assert_eq!(brought_by(&merge, "alone.txt"), Some(merge.clone()));
    for path in ["edited.txt", "again.txt", "moved.txt", "other-branch.txt", "stashed.txt", "folder.txt", "app/named.txt", "app/cased.txt", "app/copy.txt", "main.txt"] {
        assert_eq!(brought_by(&merge, path), None, "{path}");
    }
    assert_eq!(brought_by(&ordinary, "ordinary.txt"), None);
}

#[test]
fn the_uncommitted_work_goes_on_a_branch_without_what_the_scan_named() {
    let isolated = Isolated::new("preserve-branch").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    let head = commit_all(&git, &repo, "init");
    isolated.file("repo/notes.txt", b"mine\n").unwrap();
    isolated.file("repo/payload.js", b"PAYLOAD\n").unwrap();
    let checkout = Checkout {
        git: &git,
        repo: &repo,
        scratch: isolated.sandbox().scratch(),
    };
    let named = Named {
        condemned: vec![b"payload.js".to_vec()],
        ..Named::default()
    };
    let done = preserve(
        checkout,
        None,
        &named,
        None,
        MAX_SAVED_BYTES,
        "2026-01-02-030405",
    )
    .unwrap();
    assert_eq!(
        (done.branch.as_str(), done.files, done.withheld),
        ("saw/uncommitted-2026-01-02-030405", 1, 1)
    );
    let saved: BTreeSet<String> = run(&git, &repo, &["ls-tree", "-r", "--name-only", &done.branch])
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(
        saved,
        BTreeSet::from(["README.md".to_string(), "notes.txt".to_string()])
    );
    assert_eq!(run(&git, &repo, &["rev-parse", "HEAD"]), head);
    assert_eq!(
        run(&git, &repo, &["status", "--porcelain"]),
        "?? notes.txt\n?? payload.js".to_string()
    );
}

#[test]
fn a_repository_with_no_commit_has_no_branch_to_save_on() {
    let isolated = Isolated::new("preserve-unborn").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    let checkout = Checkout {
        git: &git,
        repo: &repo,
        scratch: isolated.sandbox().scratch(),
    };
    let done = preserve(
        checkout,
        None,
        &Named::default(),
        None,
        MAX_SAVED_BYTES,
        "2026-01-02-030405",
    )
    .unwrap();
    assert_eq!(
        (done.reason.as_str(), done.blocked),
        ("this repository has no commit to branch from", false)
    );
}
