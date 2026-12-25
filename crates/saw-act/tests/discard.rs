//! Tests for discarding what `saw fix` left: the fix branches in a checkout and on its origin, and the
//! pull requests they head, against a GitHub stand-in on the loopback, each in a sandbox of its own.

#[path = "../../saw-git/tests/support/mod.rs"]
mod support;

#[path = "../../saw-platform/tests/support/loopback_github.rs"]
mod loopback_github;

use saw_model::fix_report::discarded::DiscardOutcome;
use std::cell::RefCell;
use std::path::{Path, PathBuf};

use saw_act::fix::{DiscardedBranches, OriginCopies, discard_fix_branches, kept_on_github_for};
use saw_act::pull_request::close_fix_pull_requests;
use saw_git::branch_deletion::BranchTip;
use saw_git::working_tree::saved_branch::commit_tree;
use saw_git::{Folders, Git};
use saw_model::fix_report::kept_branch::{KeptBranch, KeptFor, Place};
use loopback_github::{LoopbackGithub, Received};
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::sandbox::Isolated;

const TOKEN: &str = "fake-token-for-tests";
const SLUG: &str = "your-org/your-repo";
const SAW: (&str, &str) = ("StayAwakeBot Security", "security-bot@stayawake.local");
const OPERATOR: (&str, &str) = ("T", "t@t.test");
const GITHUB: (&str, &str) = ("GitHub", "noreply@github.com");

/// An origin whose fix branches come from a script, keeping each branch it was asked to delete.
struct ScriptedOrigin {
    listed: Option<Vec<BranchTip>>,
    refused: Vec<String>,
    asked: RefCell<Vec<String>>,
}

impl OriginCopies for ScriptedOrigin {
    fn listed(&self) -> Option<Vec<BranchTip>> {
        self.listed.clone()
    }

    fn deleted(&self, branch: &BranchTip) -> bool {
        self.asked.borrow_mut().push(branch.name.clone());
        !self.refused.contains(&branch.name)
    }
}

/// An origin that lists these branches at these commits, None when it cannot be listed, and refuses to delete some.
fn origin(listed: Option<&[(&str, &str)]>, refused: &[&str]) -> ScriptedOrigin {
    let tips = |tips: &[(&str, &str)]| tips.iter().map(|(name, commit)| BranchTip { name: name.to_string(), commit: commit.to_string() }).collect();
    ScriptedOrigin { listed: listed.map(tips), refused: refused.iter().map(|name| name.to_string()).collect(), asked: RefCell::new(Vec::new()) }
}

/// Put one commit made under these names on a branch, on top of what it holds, and give the commit.
fn commit_on(git: &Git, repo: &Path, branch: &str, identity: (&str, &str)) -> String {
    let tree = run(git, repo, &["rev-parse", &format!("{branch}^{{tree}}")]);
    let parent = run(git, repo, &["rev-parse", branch]);
    let commit = commit_tree(git, repo, &tree, &parent, "a commit", identity).unwrap();
    run(git, repo, &["update-ref", &format!("refs/heads/{branch}"), &commit]);
    commit
}

const OWN_COMMITS: KeptFor = KeptFor::OwnCommits { checked_out: false };
const FIX: &str = "security/auto-clean-main";

/// Commit a change to a file on a branch, made by saw or by the operator, and give the commit.
fn change_on(git: &Git, repo: &Path, branch: &str, file: &str, text: &str, by_saw: bool) -> String {
    run(git, repo, &["switch", "-q", branch]);
    std::fs::write(repo.join(file), text).unwrap();
    run(git, repo, &["add", "-A"]);
    if by_saw {
        let tree = run(git, repo, &["write-tree"]);
        let commit = commit_tree(git, repo, &tree, &run(git, repo, &["rev-parse", "HEAD"]), "a fix", SAW).unwrap();
        run(git, repo, &["reset", "-q", "--hard", &commit]);
    } else {
        run(git, repo, &["commit", "-q", "-m", "mine"]);
    }
    let commit = run(git, repo, &["rev-parse", "HEAD"]);
    run(git, repo, &["switch", "-q", "main"]);
    commit
}

fn kept(place: Place, name: &str, kept_for: KeptFor) -> KeptBranch {
    KeptBranch { place, name: name.to_string(), kept_for }
}

/// The local branches a repository has.
fn local_branches(git: &Git, repo: &Path) -> String {
    run(git, repo, &["for-each-ref", "--format=%(refname:short)", "refs/heads"])
}

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

fn run(git: &Git, repo: &Path, args: &[&str]) -> String {
    support::fixture_git(&git.inherited, repo, args, &[])
}

/// A repository on `main` with one commit, its origin named, and the branches given.
fn repository(isolated: &Isolated, git: &Git, branches: &[&str]) -> PathBuf {
    let repo = isolated.folder("project").unwrap();
    run(git, &repo, &["init", "-q", "-b", "main"]);
    for (key, value) in [("user.name", "T"), ("user.email", "t@t.test"), ("commit.gpgsign", "false")] {
        run(git, &repo, &["config", key, value]);
    }
    run(git, &repo, &["commit", "-q", "--allow-empty", "-m", "first"]);
    run(git, &repo, &["remote", "add", "origin", "https://github.com/your-org/your-repo.git"]);
    for branch in branches {
        run(git, &repo, &["branch", branch]);
    }
    repo
}

fn calls(received: &[Received]) -> Vec<String> {
    received.iter().map(|request| format!("{} {} {}", request.method, request.path, String::from_utf8_lossy(&request.body))).collect()
}

#[test]
fn the_local_fix_branches_and_every_copy_the_origin_lists_are_deleted() {
    let isolated = Isolated::new("discard-origin-copies").unwrap();
    let git = git_in(&isolated);
    let repo = repository(&isolated, &git, &["security/auto-clean", "feature"]);
    let first = run(&git, &repo, &["rev-parse", "main"]);
    let origin = origin(Some(&[("security/auto-clean", &first), ("security/auto-clean-main", &first)]), &["security/auto-clean-main"]);
    let done = discard_fix_branches(&git, &repo, Some(&origin));
    assert_eq!(done, DiscardedBranches {
        deleted: vec!["local security/auto-clean".into(), "remote security/auto-clean".into()],
        failed: vec!["remote security/auto-clean-main".into()],
        kept: Vec::new(),
        origin_unchecked: false,
        origin_gave_no_answer: false,
        never_pushed: false,
    });
    assert_eq!(*origin.asked.borrow(), ["security/auto-clean", "security/auto-clean-main"]);
    assert_eq!(run(&git, &repo, &["for-each-ref", "--format=%(refname:short)", "refs/heads"]), "feature\nmain");
}

#[test]
fn an_origin_holding_no_copy_says_the_branch_was_never_pushed_and_one_that_cannot_answer_is_said() {
    let isolated = Isolated::new("discard-never-pushed").unwrap();
    let git = git_in(&isolated);
    let repo = repository(&isolated, &git, &["security/auto-clean"]);
    let done = discard_fix_branches(&git, &repo, Some(&origin(Some(&[]), &[])));
    assert!(done.never_pushed && !done.origin_unchecked, "{done:?}");
    run(&git, &repo, &["branch", "security/auto-clean"]);
    let done = discard_fix_branches(&git, &repo, Some(&origin(None, &[])));
    assert!(done.origin_unchecked && !done.never_pushed && !done.complete(), "{done:?}");
    assert_eq!(done.deleted, ["local security/auto-clean"]);
    run(&git, &repo, &["branch", "security/auto-clean"]);
    run(&git, &repo, &["remote", "set-url", "origin", "../elsewhere"]);
    let done = discard_fix_branches(&git, &repo, Some(&origin(None, &[])));
    assert!(done.origin_unchecked && done.complete(), "{done:?}");
}

#[test]
fn a_branch_holding_a_commit_saw_did_not_make_is_kept_and_named() {
    let isolated = Isolated::new("discard-own-branch").unwrap();
    let git = git_in(&isolated);
    let repo = repository(&isolated, &git, &["security/auto-clean-main", "security/auto-clean-rules", "security/auto-clean-web", "security/auto-cleanup"]);
    let first = run(&git, &repo, &["rev-parse", "main"]);
    commit_on(&git, &repo, "security/auto-clean-main", SAW);
    let own = commit_on(&git, &repo, "security/auto-clean-rules", OPERATOR);
    commit_on(&git, &repo, "security/auto-clean-web", SAW);
    let on_top = commit_on(&git, &repo, "security/auto-clean-web", OPERATOR);
    let origin = origin(Some(&[("security/auto-clean-rules", &own), ("security/auto-clean-web", &on_top), ("security/auto-cleanup", &first)]), &[]);
    let done = discard_fix_branches(&git, &repo, Some(&origin));
    assert_eq!((done.deleted, done.failed), (vec!["local security/auto-clean-main".to_string()], Vec::new()));
    let (rules, web) = ("security/auto-clean-rules", "security/auto-clean-web");
    let own_commits = |place, name| kept(place, name, OWN_COMMITS);
    assert_eq!(done.kept, [own_commits(Place::Local, rules), own_commits(Place::Local, web), own_commits(Place::Origin, rules), own_commits(Place::Origin, web)]);
    assert!(origin.asked.borrow().is_empty());
    assert_eq!(run(&git, &repo, &["for-each-ref", "--format=%(refname:short)", "refs/heads"]), "main\nsecurity/auto-clean-rules\nsecurity/auto-clean-web\nsecurity/auto-cleanup");
}

/// Merge a commit into a branch, committed under the name and email given, and give the merge.
fn merge_into(git: &Git, repo: &Path, branch: &str, merged: &str, committer: (&str, &str)) -> String {
    run(git, repo, &["switch", "-q", branch]);
    run(git, repo, &["merge", "-q", "--no-ff", "--no-edit", merged]);
    let raw = run(git, repo, &["cat-file", "commit", "HEAD"]);
    let committed = |line: &str| if line.starts_with("committer ") { format!("committer {} <{}> 1700000000 +0000", committer.0, committer.1) } else { line.to_string() };
    std::fs::write(repo.join(".git/merge"), raw.lines().map(committed).collect::<Vec<_>>().join("\n") + "\n").unwrap();
    let commit = run(git, repo, &["hash-object", "-t", "commit", "-w", ".git/merge"]);
    run(git, repo, &["reset", "-q", "--hard", &commit]);
    let merge = run(git, repo, &["rev-parse", "HEAD"]);
    run(git, repo, &["switch", "-q", "main"]);
    merge
}

#[test]
fn a_fix_branch_github_merged_the_base_into_or_another_branch_holds_is_deleted() {
    let isolated = Isolated::new("discard-merged-base").unwrap();
    let git = git_in(&isolated);
    let repo = repository(&isolated, &git, &[FIX, "security/auto-clean-web"]);
    change_on(&git, &repo, FIX, "fixed.js", "clean\n", true);
    change_on(&git, &repo, "main", "later.js", "later\n", false);
    merge_into(&git, &repo, FIX, "main", GITHUB);
    change_on(&git, &repo, "security/auto-clean-web", "mine.js", "mine\n", false);
    run(&git, &repo, &["branch", "mine", "security/auto-clean-web"]);
    let done = discard_fix_branches(&git, &repo, None);
    assert_eq!((done.deleted.len(), done.kept), (2, Vec::new()));
}

#[test]
fn a_merge_the_operator_made_keeps_the_branch() {
    let isolated = Isolated::new("discard-own-merge").unwrap();
    let git = git_in(&isolated);
    let repo = repository(&isolated, &git, &[FIX]);
    change_on(&git, &repo, FIX, "fixed.js", "clean\n", true);
    change_on(&git, &repo, "main", "later.js", "later\n", false);
    for committer in [OPERATOR, (OPERATOR.0, GITHUB.1)] {
        merge_into(&git, &repo, FIX, "main", committer);
        assert_eq!(discard_fix_branches(&git, &repo, None).kept, [kept(Place::Local, FIX, OWN_COMMITS)]);
        run(&git, &repo, &["update-ref", &format!("refs/heads/{FIX}"), &format!("{FIX}^")]);
    }
}

#[test]
fn an_email_holding_a_tab_is_read_whole() {
    let isolated = Isolated::new("discard-tab-in-email").unwrap();
    let git = git_in(&isolated);
    let repo = repository(&isolated, &git, &[FIX]);
    commit_on(&git, &repo, FIX, (OPERATOR.0, &format!("{}\t{}", SAW.1, SAW.1)));
    assert_eq!(discard_fix_branches(&git, &repo, None).kept, [kept(Place::Local, FIX, OWN_COMMITS)]);
}

#[test]
fn a_repository_that_shows_its_history_in_another_encoding_keeps_the_operators_commits() {
    let isolated = Isolated::new("discard-encoding").unwrap();
    let git = git_in(&isolated);
    let repo = repository(&isolated, &git, &[FIX, "security/auto-clean-web"]);
    change_on(&git, &repo, FIX, "mine.js", "mine\n", false);
    change_on(&git, &repo, "security/auto-clean-web", "fixed.js", "clean\n", true);
    for encoding in ["UTF-16", "UTF-16BE", "UTF-16LE"] {
        run(&git, &repo, &["config", "i18n.logOutputEncoding", encoding]);
        assert_eq!(discard_fix_branches(&git, &repo, None).kept, [kept(Place::Local, FIX, OWN_COMMITS)]);
    }
    assert_eq!(local_branches(&git, &repo), format!("main\n{FIX}"));
}

#[test]
fn a_commit_that_no_other_branch_holds_keeps_the_branch_whatever_else_names_it() {
    let isolated = Isolated::new("discard-weak-holders").unwrap();
    let git = git_in(&isolated);
    let repo = repository(&isolated, &git, &[FIX]);
    let first = run(&git, &repo, &["rev-parse", "main"]);
    let own = change_on(&git, &repo, FIX, "mine.js", "mine\n", false);
    run(&git, &repo, &["tag", "v1", &own]);
    run(&git, &repo, &["symbolic-ref", "refs/heads/alias", &format!("refs/heads/{FIX}")]);
    for fetched in ["refs/remotes/origin/pr/7", "refs/remotes/old/security/auto-clean-main", "refs/remotes/origin/gone", &format!("refs/remotes/origin/{FIX}")] {
        run(&git, &repo, &["update-ref", fetched, &own]);
    }
    run(&git, &repo, &["symbolic-ref", "refs/remotes/origin/HEAD", &format!("refs/remotes/origin/{FIX}")]);
    run(&git, &repo, &["switch", "-q", "--detach", &own]);
    let origin = origin(Some(&[("main", &first), (FIX, &own)]), &[]);
    let done = discard_fix_branches(&git, &repo, Some(&origin));
    assert_eq!(done.kept, [Place::Local, Place::Origin].map(|place| kept(place, FIX, OWN_COMMITS)));
}

#[test]
fn a_kept_branch_that_is_checked_out_is_said_to_be() {
    let isolated = Isolated::new("discard-checked-out").unwrap();
    let git = git_in(&isolated);
    let repo = repository(&isolated, &git, &[FIX]);
    change_on(&git, &repo, FIX, "mine.js", "mine\n", false);
    run(&git, &repo, &["switch", "-q", FIX]);
    assert_eq!(discard_fix_branches(&git, &repo, None).kept, [kept(Place::Local, FIX, KeptFor::OwnCommits { checked_out: true })]);
}

#[test]
fn an_origins_branch_whose_name_only_ends_like_a_fix_branch_stays() {
    let isolated = Isolated::new("discard-prefixed-name").unwrap();
    let git = git_in(&isolated);
    let repo = repository(&isolated, &git, &[FIX]);
    let own = change_on(&git, &repo, FIX, "mine.js", "mine\n", false);
    let origin = origin(Some(&[("origin/security/auto-clean-main", &own)]), &[]);
    let done = discard_fix_branches(&git, &repo, Some(&origin));
    assert_eq!((done.deleted, done.kept), (vec![format!("local {FIX}")], Vec::new()));
    assert!(origin.asked.borrow().is_empty());
}

#[test]
fn a_clone_without_every_branch_of_origin_keeps_the_branch_and_asks_for_them() {
    let isolated = Isolated::new("discard-one-branch").unwrap();
    let git = git_in(&isolated);
    let repo = repository(&isolated, &git, &[FIX]);
    let fix = change_on(&git, &repo, FIX, "a.js", "clean\n", true);
    run(&git, &repo, &["switch", "-q", FIX]);
    run(&git, &repo, &["branch", "-D", "main"]);
    let origin = origin(Some(&[("main", &"b".repeat(40)), (FIX, &fix)]), &[]);
    let done = discard_fix_branches(&git, &repo, Some(&origin));
    assert_eq!(done.kept, [Place::Local, Place::Origin].map(|place| kept(place, FIX, KeptFor::BranchesNotFetched)));
}

#[test]
fn a_clone_cut_short_at_saws_commit_keeps_the_branch_and_says_so() {
    let isolated = Isolated::new("discard-cut-short").unwrap();
    let git = git_in(&isolated);
    let repo = repository(&isolated, &git, &["security/auto-clean-main"]);
    change_on(&git, &repo, "security/auto-clean-main", "mine.js", "mine\n", false);
    let fix = change_on(&git, &repo, "security/auto-clean-main", "a.js", "clean\n", true);
    std::fs::write(repo.join(".git/shallow"), format!("{fix}\n")).unwrap();
    let done = discard_fix_branches(&git, &repo, None);
    assert_eq!((done.deleted, done.kept), (Vec::new(), vec![kept(Place::Local, "security/auto-clean-main", KeptFor::HistoryCutShort { names_an_origin: true })]));
    run(&git, &repo, &["remote", "rename", "origin", "upstream"]);
    assert_eq!(discard_fix_branches(&git, &repo, None).kept, [kept(Place::Local, "security/auto-clean-main", KeptFor::HistoryCutShort { names_an_origin: false })]);
}

#[test]
fn a_fix_branch_that_points_at_another_branch_goes_and_the_other_stays() {
    let isolated = Isolated::new("discard-symbolic").unwrap();
    let git = git_in(&isolated);
    let repo = repository(&isolated, &git, &["work"]);
    change_on(&git, &repo, "work", "mine.js", "mine\n", false);
    run(&git, &repo, &["symbolic-ref", "refs/heads/security/auto-clean", "refs/heads/work"]);
    let done = discard_fix_branches(&git, &repo, None);
    assert_eq!((done.deleted, local_branches(&git, &repo).as_str()), (vec!["local security/auto-clean".to_string()], "main\nwork"));
}

#[test]
fn a_branch_whose_history_git_cannot_read_is_kept() {
    let isolated = Isolated::new("discard-broken-history").unwrap();
    let git = git_in(&isolated);
    let repo = repository(&isolated, &git, &[FIX]);
    let own = change_on(&git, &repo, FIX, "mine.js", "mine\n", false);
    change_on(&git, &repo, FIX, "a.js", "clean\n", true);
    std::fs::remove_file(repo.join(".git/objects").join(&own[..2]).join(&own[2..])).unwrap();
    std::fs::write(repo.join(".git/refs/heads/security/auto-clean-web"), format!("{}\n", "1".repeat(40))).unwrap();
    let done = discard_fix_branches(&git, &repo, None);
    assert_eq!(done.kept, [FIX, "security/auto-clean-web"].map(|name| kept(Place::Local, name, KeptFor::HistoryUnread)));
}

#[test]
fn an_origins_copy_at_a_commit_this_repository_does_not_hold_is_kept() {
    let isolated = Isolated::new("discard-unknown-commit").unwrap();
    let git = git_in(&isolated);
    let repo = repository(&isolated, &git, &[]);
    let origin = origin(Some(&[("security/auto-clean-main", &"a".repeat(40))]), &[]);
    let done = discard_fix_branches(&git, &repo, Some(&origin));
    assert_eq!((done.kept, done.deleted.len()), (vec![kept(Place::Origin, "security/auto-clean-main", KeptFor::BranchesNotFetched)], 0));
    assert!(origin.asked.borrow().is_empty());
}

/// One commit GitHub lists: how many parents it has, then the name and email of its author and of its committer.
type Listed = (usize, (&'static str, &'static str), (&'static str, &'static str));

/// GitHub's answer comparing two commits: each commit past the base.
fn compared(commits: &[Listed], every: usize) -> (u16, String) {
    let commit = |(parents, author, committer): &Listed| {
        let parents = vec![r#"{"sha": "b"}"#; *parents].join(", ");
        let maker = |(name, email): &(&str, &str)| format!(r#"{{"name": "{name}", "email": "{email}"}}"#);
        format!(r#"{{"parents": [{parents}], "commit": {{"author": {}, "committer": {}}}}}"#, maker(author), maker(committer))
    };
    (200, format!(r#"{{"total_commits": {every}, "commits": [{}]}}"#, commits.iter().map(commit).collect::<Vec<_>>().join(", ")))
}

fn main_is_the_default() -> (u16, String) {
    (200, r#"{"default_branch": "main"}"#.to_string())
}

/// What a comparison with each of these commits asks GitHub, the default branch asked for before `main`'s.
fn comparisons(bases: &[&str]) -> Vec<String> {
    let compare = |base: &&str| format!("GET /repos/your-org/your-repo/compare/{base}...ccc ");
    let default = |base: &&str| (*base == "aaa").then(|| "GET /repos/your-org/your-repo ".to_string());
    bases.iter().flat_map(|base| default(base).into_iter().chain([compare(base)])).collect()
}

#[test]
fn a_github_branch_is_kept_for_any_commit_past_its_base_that_saw_did_not_make() {
    let tip = |name: &str, commit: &str| BranchTip { name: name.to_string(), commit: commit.to_string() };
    let branches = [tip("main", "aaa"), tip("release/1", "bbb"), tip("security/auto-clean-release-1", "ccc")];
    for (answer, expected) in [
        (compared(&[(1, SAW, SAW)], 1), None),
        (compared(&[(1, SAW, GITHUB), (2, OPERATOR, GITHUB)], 2), None),
        (compared(&[(1, OPERATOR, GITHUB), (1, SAW, SAW)], 2), Some(OWN_COMMITS)),
        (compared(&[(1, SAW, SAW), (2, OPERATOR, OPERATOR)], 2), Some(OWN_COMMITS)),
        (compared(&[(1, SAW, SAW), (2, OPERATOR, (OPERATOR.0, GITHUB.1))], 2), Some(OWN_COMMITS)),
        (compared(&[(1, SAW, OPERATOR)], 1), Some(OWN_COMMITS)),
        (compared(&[(1, SAW, SAW)], 251), Some(KeptFor::HistoryUnread)),
        ((404, "{}".to_string()), Some(KeptFor::HistoryUnread)),
    ] {
        let stand_in = LoopbackGithub::start(vec![answer.clone(), main_is_the_default(), answer]).unwrap();
        let fetch = |request: &Request| -> Result<Response, NetworkError> { stand_in.fetch(request) };
        assert_eq!(kept_on_github_for(&fetch, SLUG, &branches, &branches[2], Some(TOKEN)), expected);
        assert_eq!(calls(&stand_in.received()), comparisons(if expected.is_none() { &["bbb"] } else { &["bbb", "aaa"] }));
    }
}

#[test]
fn a_github_branch_is_compared_with_every_branch_it_may_be_named_for_and_the_default_branch() {
    let tip = |name: &str, commit: &str| BranchTip { name: name.to_string(), commit: commit.to_string() };
    let branches = [tip("release", "eee"), tip("release-2", "bbb"), tip("release/2", "ddd"), tip("main", "aaa"), tip("security/auto-clean-release-2", "ccc")];
    let (saws, both) = (compared(&[(1, SAW, SAW)], 1), compared(&[(1, OPERATOR, OPERATOR), (1, SAW, SAW)], 2));
    for (named, default, expected, asked) in [
        (vec![saws.clone()], None, None, vec!["bbb"]),
        (vec![both.clone(), saws.clone()], None, None, vec!["bbb", "ddd"]),
        (vec![both.clone(); 3], Some(saws), None, vec!["bbb", "ddd", "eee", "aaa"]),
        (vec![both.clone(); 3], Some(both), Some(OWN_COMMITS), vec!["bbb", "ddd", "eee", "aaa"]),
    ] {
        let default = default.map(|answer| vec![main_is_the_default(), answer]).unwrap_or_default();
        let stand_in = LoopbackGithub::start([named, default].concat()).unwrap();
        let fetch = |request: &Request| -> Result<Response, NetworkError> { stand_in.fetch(request) };
        assert_eq!(kept_on_github_for(&fetch, SLUG, &branches, &branches[4], None), expected);
        assert_eq!(calls(&stand_in.received()), comparisons(&asked));
    }
}

#[test]
fn a_github_branch_named_for_no_branch_left_is_compared_with_the_default_branch() {
    let tip = |name: &str, commit: &str| BranchTip { name: name.to_string(), commit: commit.to_string() };
    let branches = [tip("main", "aaa"), tip("security/auto-clean", "ccc")];
    let stand_in = LoopbackGithub::start(vec![main_is_the_default(), compared(&[(1, SAW, SAW)], 1)]).unwrap();
    let fetch = |request: &Request| -> Result<Response, NetworkError> { stand_in.fetch(request) };
    assert_eq!(kept_on_github_for(&fetch, SLUG, &branches, &branches[1], None), None);
    assert_eq!(calls(&stand_in.received()), ["GET /repos/your-org/your-repo ", "GET /repos/your-org/your-repo/compare/aaa...ccc "]);
}

#[test]
fn a_github_branch_that_is_the_default_is_not_compared_with_itself() {
    let tip = |name: &str, commit: &str| BranchTip { name: name.to_string(), commit: commit.to_string() };
    let branches = [tip("main", "bbb"), tip(FIX, "ccc")];
    let default = (200, format!(r#"{{"default_branch": "{FIX}"}}"#));
    let stand_in = LoopbackGithub::start(vec![compared(&[(1, OPERATOR, OPERATOR)], 1), default, compared(&[], 0)]).unwrap();
    let fetch = |request: &Request| -> Result<Response, NetworkError> { stand_in.fetch(request) };
    assert_eq!(kept_on_github_for(&fetch, SLUG, &branches, &branches[1], None), Some(OWN_COMMITS));
    assert_eq!(stand_in.received().len(), 2);
}

#[test]
fn each_open_pull_request_a_fix_branch_heads_is_closed_with_the_token() {
    let stand_in = LoopbackGithub::start(vec![
        (200, r#"[{"number": 3}]"#.into()),
        (200, r#"{"number": 3, "state": "closed"}"#.into()),
        (200, "[]".into()),
    ])
    .unwrap();
    let fetch = |request: &Request| -> Result<Response, NetworkError> { stand_in.fetch(request) };
    let heads = ["security/auto-clean".to_string(), "security/auto-clean-main".to_string(), "security/auto-cleanup".to_string()];
    assert_eq!(close_fix_pull_requests(&fetch, SLUG, Some(&heads), Some(TOKEN)), DiscardOutcome::done("your-org/your-repo: closed PR #3".into()));
    let received = stand_in.received();
    assert_eq!(calls(&received), [
        "GET /repos/your-org/your-repo/pulls?state=open&head=your-org:security/auto-clean ",
        r#"PATCH /repos/your-org/your-repo/pulls/3 {"state": "closed"}"#,
        "GET /repos/your-org/your-repo/pulls?state=open&head=your-org:security/auto-clean-main ",
    ]);
    assert!(received.iter().all(|request| request.headers.iter().any(|(name, value)| name.eq_ignore_ascii_case("Authorization") && value == "Bearer fake-token-for-tests")));
}

#[test]
fn a_pull_request_left_open_beside_a_closed_one_and_a_list_github_did_not_give_are_said() {
    let heads = ["security/auto-clean".to_string(), "security/auto-clean-main".to_string()];
    let closed = || (200, r#"{"number": 3, "state": "closed"}"#.to_string());
    let refused = || (403, r#"{"message": "Resource not accessible"}"#.to_string());
    let open = |number: u8| (200, format!(r#"[{{"number": {number}}}]"#));
    let unlisted = "could not check for an open PR of security/auto-clean-main; check your connection and sign-in, then run this again";
    let cases = [
        (vec![open(3), closed(), open(4), refused()], "closed PR #3; failed to close #4 (network/SSL or token scope)".to_string()),
        (vec![open(3), closed(), (502, "gateway".to_string())], format!("closed PR #3; {unlisted}")),
        (vec![(200, "[]".to_string()), (401, "{}".to_string())], unlisted.to_string()),
    ];
    for (answers, said) in cases {
        let stand_in = LoopbackGithub::start(answers).unwrap();
        let fetch = |request: &Request| -> Result<Response, NetworkError> { stand_in.fetch(request) };
        assert_eq!(close_fix_pull_requests(&fetch, SLUG, Some(&heads), Some(TOKEN)), DiscardOutcome::unfinished(format!("your-org/your-repo: {said}")));
    }
}

#[test]
fn a_pull_request_github_refuses_to_close_is_said_and_unlisted_branches_send_nothing() {
    let stand_in = LoopbackGithub::start(vec![(200, r#"[{"number": 4}]"#.into()), (403, r#"{"message": "Resource not accessible"}"#.into())]).unwrap();
    let fetch = |request: &Request| -> Result<Response, NetworkError> { stand_in.fetch(request) };
    let heads = ["security/auto-clean".to_string()];
    assert_eq!(close_fix_pull_requests(&fetch, SLUG, Some(&heads), Some(TOKEN)), DiscardOutcome::unfinished("your-org/your-repo: failed to close PR (network/SSL or token scope)".into()));
    assert_eq!(close_fix_pull_requests(&fetch, SLUG, None, Some(TOKEN)), DiscardOutcome::unfinished("your-org/your-repo: FAILED to list remote branches".into()));
    assert_eq!(close_fix_pull_requests(&fetch, SLUG, Some(&[]), Some(TOKEN)), DiscardOutcome::done("your-org/your-repo: no open 'security/auto-clean' PR".into()));
    assert_eq!(stand_in.received().len(), 2);
}
