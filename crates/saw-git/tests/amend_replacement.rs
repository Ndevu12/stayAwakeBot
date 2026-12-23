//! Tests the replacement half of amending history: a corrected tree, a move that keeps staged work,
//! and the decision whether a rewrite signs.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_git::working_tree::prepared_move::HeldBefore;
use saw_git::write::amend::{KeptWork, point_branch_at};
use saw_git::write::replacement::replacement_tree;
use saw_git::write::signing_decision::signing_status;
use saw_git::{Folders, Git};
use saw_platform::programs::{self, Invocation};
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;

fn sandboxed_git(isolated: &Isolated) -> Git {
    let mut env = isolated.sandbox().env().os_variables().clone();
    env.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
    Git::new(Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() }, env)
}

fn must(git: &Git, folder: &Path, args: &[&str]) -> String {
    let invocation = Invocation {
        program: saw_git::real_git(&git.inherited).expect("git is on PATH"),
        args: args.iter().map(|arg| arg.to_string()).collect(),
        env: git.inherited.clone(),
        cwd: Some(folder.to_path_buf()),
        timeout: Duration::from_secs(60),
        ..Invocation::default()
    };
    let done = programs::run(&invocation).expect("git ran");
    assert!(done.succeeded(), "git {args:?}: {}", String::from_utf8_lossy(&done.stderr));
    String::from_utf8_lossy(&done.stdout).trim().to_string()
}

/// Make a repository whose first commit holds `a.txt` and whose second adds `b.txt`, giving it and the two ids.
fn two_commits(isolated: &Isolated, git: &Git) -> (PathBuf, String, String) {
    let repo = isolated.folder("repo").unwrap();
    must(git, &repo, &["init", "-q", "-b", "main"]);
    for (key, value) in [("user.name", "Ada"), ("user.email", "ada@example.test"), ("commit.gpgsign", "false")] {
        must(git, &repo, &["config", key, value]);
    }
    fs::write(repo.join("a.txt"), "one\n").unwrap();
    must(git, &repo, &["add", "a.txt"]);
    must(git, &repo, &["commit", "-qm", "first"]);
    let first = must(git, &repo, &["rev-parse", "HEAD"]);
    fs::write(repo.join("a.txt"), "two\n").unwrap();
    fs::write(repo.join("b.txt"), "bee\n").unwrap();
    must(git, &repo, &["add", "-A"]);
    must(git, &repo, &["commit", "-qm", "second"]);
    (repo.clone(), first, must(git, &repo, &["rev-parse", "HEAD"]))
}

#[test]
fn a_flagged_path_is_reverted_to_its_parent_or_removed_when_no_parent_held_it() {
    let isolated = Isolated::new("amend-replacement-tree").unwrap();
    let git = sandboxed_git(&isolated);
    let (repo, first, second) = two_commits(&isolated, &git);
    let flagged = [SurrogateText::from("a.txt"), SurrogateText::from("b.txt")];
    let replaced = replacement_tree(&git, isolated.sandbox().scratch(), &repo, &second, &flagged, None).unwrap();
    assert_eq!((replaced.reverted, replaced.removed), (vec![flagged[0].clone()], vec![flagged[1].clone()]));
    assert_eq!(replaced.tree, must(&git, &repo, &["rev-parse", &format!("{first}^{{tree}}")]));
    let unnamed = replacement_tree(&git, isolated.sandbox().scratch(), &repo, &second, &[], None).unwrap_err();
    assert_eq!((unnamed.kind, unnamed.reason.as_str()), ("unnamed", "no path was named to replace"));
}

#[test]
fn a_kept_path_stays_staged_across_the_move_and_its_entry_is_recorded() {
    let isolated = Isolated::new("amend-kept-move").unwrap();
    let git = sandboxed_git(&isolated);
    let (repo, first, second) = two_commits(&isolated, &git);
    fs::write(repo.join("a.txt"), "mine\n").unwrap();
    must(&git, &repo, &["add", "a.txt"]);
    let keep = BTreeSet::from([b"a.txt".to_vec()]);
    let mut before = HeldBefore::default();
    let kept = KeptWork { keep: Some(&keep), record: Some(&mut before), restore: None };
    assert_eq!(point_branch_at(&git, isolated.sandbox().scratch(), &repo, "main", &first, &second, kept), Ok(true));
    let mine = must(&git, &repo, &["rev-parse", ":a.txt"]);
    assert_eq!(before.staged.get(b"a.txt".as_slice()), Some(&Some((b"100644".to_vec(), mine.into_bytes()))));
    assert_eq!(must(&git, &repo, &["status", "--porcelain"]), "M  a.txt");
}

#[test]
fn a_rewrite_signs_only_when_asked_and_a_signer_proves_it_can() {
    let isolated = Isolated::new("amend-signing-decision").unwrap();
    let git = sandboxed_git(&isolated);
    let (repo, _, _) = two_commits(&isolated, &git);
    let scratch = isolated.sandbox().scratch();
    let unasked = signing_status(&git, scratch, &repo, false, None);
    assert_eq!((unasked.required, unasked.available), (false, false));
    let absent = isolated.folder("keys").unwrap().join("absent");
    for (key, value) in [("gpg.format", "ssh"), ("user.signingkey", absent.to_str().unwrap()), ("commit.gpgsign", "true")] {
        must(&git, &repo, &["config", key, value]);
    }
    let owed = signing_status(&git, scratch, &repo, false, None);
    assert!(owed.signature_owed_but_unavailable(), "{owed:?}");
    assert!(owed.reason.starts_with("commit.gpgsign is true but no ssh signature could be produced: "), "{}", owed.reason);
    assert!(!owed.rewrite_signing().signs);
}

/// Make a repository whose first commit holds `near.txt` and `far/a.txt`, and whose second changes both and adds `far/b.txt`,
/// then leave `far/` out of its folder with `options`.
fn two_commits_left_out(isolated: &Isolated, git: &Git, options: &[&str]) -> (PathBuf, String, String) {
    let (repo, _, _) = two_commits(isolated, git);
    fs::create_dir(repo.join("far")).unwrap();
    let mut commits = Vec::new();
    for (text, files) in [("one\n", ["near.txt", "far/a.txt"].as_slice()), ("two\n", ["near.txt", "far/a.txt", "far/b.txt"].as_slice())] {
        for file in files {
            fs::write(repo.join(file), text).unwrap();
        }
        must(git, &repo, &["add", "-A"]);
        must(git, &repo, &["commit", "-qm", text.trim()]);
        commits.push(must(git, &repo, &["rev-parse", "HEAD"]));
    }
    must(git, &repo, &[&["sparse-checkout", "set"], options].concat());
    assert!(!repo.join("far").exists());
    (repo, commits.remove(0), commits.remove(0))
}

#[test]
fn a_move_and_its_undo_leave_out_what_the_checkout_left_out() {
    let forms: [(&str, &[&str]); 3] = [("cone", &["--cone"]), ("sparse-index", &["--cone", "--sparse-index"]), ("patterns", &["--no-cone", "/*", "!/far/"])];
    for (name, options) in forms {
        let isolated = Isolated::new(&format!("amend-left-out-{name}")).unwrap();
        let git = sandboxed_git(&isolated);
        let (repo, first, second) = two_commits_left_out(&isolated, &git, options);
        let folder_holds = |near: &str, marked: &str| {
            assert_eq!(fs::read_to_string(repo.join("near.txt")).unwrap(), near, "{name}");
            assert!(!repo.join("far").exists(), "{name}");
            assert_eq!(must(&git, &repo, &["status", "--porcelain"]), "", "{name}");
            assert_eq!(must(&git, &repo, &["ls-files", "-t", "far"]), marked, "{name}");
        };
        let mut before = HeldBefore::default();
        let kept = KeptWork { record: Some(&mut before), ..KeptWork::default() };
        assert_eq!(point_branch_at(&git, isolated.sandbox().scratch(), &repo, "main", &first, &second, kept), Ok(true), "{name}");
        folder_holds("one\n", "S far/a.txt");
        let kept = KeptWork { restore: Some(&before), ..KeptWork::default() };
        assert_eq!(point_branch_at(&git, isolated.sandbox().scratch(), &repo, "main", &second, &first, kept), Ok(true), "{name}");
        folder_holds("two\n", "S far/a.txt\nS far/b.txt");
    }
}

#[test]
fn a_changed_file_in_a_folder_the_sparse_index_holds_as_one_entry_stays_listed_once() {
    let isolated = Isolated::new("amend-left-out-collapsed").unwrap();
    let git = sandboxed_git(&isolated);
    let (repo, _, _) = two_commits(&isolated, &git);
    let mut commits = Vec::new();
    for text in ["one\n", "two\n"] {
        for (folder, content) in [("near", "near\n"), ("zone", text)] {
            fs::create_dir_all(repo.join(folder)).unwrap();
            fs::write(repo.join(folder).join("a.txt"), content).unwrap();
        }
        must(&git, &repo, &["add", "-A"]);
        must(&git, &repo, &["commit", "-qm", text.trim()]);
        commits.push(must(&git, &repo, &["rev-parse", "HEAD"]));
    }
    must(&git, &repo, &["sparse-checkout", "set", "--cone", "--sparse-index", "near"]);
    for (old, new) in [(&commits[1], &commits[0]), (&commits[0], &commits[1])] {
        assert_eq!(point_branch_at(&git, isolated.sandbox().scratch(), &repo, "main", new, old, KeptWork::default()), Ok(true));
        let stored = must(&git, &repo, &["rev-parse", &format!("{new}:zone/a.txt")]);
        assert_eq!(must(&git, &repo, &["ls-files", "-s", "zone"]), format!("100644 {stored} 0\tzone/a.txt"));
        assert_eq!(must(&git, &repo, &["status", "--porcelain"]), "");
    }
}

/// Move `main` from `old` to `new` and back with `path` kept, telling what the index marks after the first move.
fn moved_and_put_back(isolated: &Isolated, git: &Git, repo: &Path, (old, new): (&str, &str), path: &str) -> String {
    let (scratch, keep, mut before) = (isolated.sandbox().scratch(), BTreeSet::from([path.as_bytes().to_vec()]), HeldBefore::default());
    let kept = KeptWork { keep: Some(&keep), record: Some(&mut before), restore: None };
    assert_eq!(point_branch_at(git, scratch, repo, "main", new, old, kept), Ok(true));
    let marked = must(git, repo, &["ls-files", "-v", path]);
    let kept = KeptWork { keep: Some(&keep), record: None, restore: Some(&before) };
    assert_eq!(point_branch_at(git, scratch, repo, "main", old, new, kept), Ok(true));
    marked
}

#[test]
fn a_file_left_out_stays_so_when_your_change_to_it_is_kept_and_one_on_disk_is_shown() {
    let isolated = Isolated::new("amend-left-out-kept").unwrap();
    let git = sandboxed_git(&isolated);
    let (repo, first, second) = two_commits_left_out(&isolated, &git, &["--cone"]);
    let own = isolated.file("own.txt", b"my own\n").unwrap();
    let own = must(&git, &repo, &["hash-object", "-w", &own.to_string_lossy()]);
    must(&git, &repo, &["update-index", "--cacheinfo", &format!("100644,{own},far/a.txt")]);
    must(&git, &repo, &["update-index", "--skip-worktree", "far/a.txt"]);
    let seen = || (must(&git, &repo, &["ls-files", "-v", "-s"]), must(&git, &repo, &["status", "--porcelain"]));
    let staged = seen();
    assert_eq!(moved_and_put_back(&isolated, &git, &repo, (&second, &first), "far/a.txt"), "S far/a.txt");
    assert_eq!(seen(), staged);
    assert!(!repo.join("far").exists());

    must(&git, &repo, &["reset", "-q", "--hard"]);
    must(&git, &repo, &["sparse-checkout", "disable"]);
    for (mark, unmark, shown) in [("--skip-worktree", "--no-skip-worktree", "S near.txt"), ("--assume-unchanged", "--no-assume-unchanged", "h near.txt")] {
        for (own, shown) in [("my own\n", "H near.txt"), ("one\n", shown)] {
            fs::write(repo.join("near.txt"), own).unwrap();
            must(&git, &repo, &["update-index", mark, "near.txt"]);
            let marked = seen();
            assert_eq!(moved_and_put_back(&isolated, &git, &repo, (&second, &first), "near.txt"), shown, "{own}");
            assert_eq!(seen(), marked, "{own}");
            assert_eq!(fs::read_to_string(repo.join("near.txt")).unwrap(), own);
            must(&git, &repo, &["update-index", unmark, "near.txt"]);
        }
    }
}
