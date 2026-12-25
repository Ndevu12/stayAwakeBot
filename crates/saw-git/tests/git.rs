//! Tests for running git.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_git::calls::{DIFF_LINES_AT, DIFF_NAMES, MERGE_TREE, REV_PARSE_REVISION, registered_call};
use saw_git::handed_over::HANDED_OVER_TO;
use saw_git::*;

mod support;

struct GitFixture {
    isolated: saw_platform::sandbox::Isolated,
    root: PathBuf,
    folders: Folders,
    inherited: BTreeMap<OsString, OsString>,
}

impl GitFixture {
    fn new(name: &str) -> GitFixture {
        let isolated = saw_platform::sandbox::Isolated::new(name).unwrap();
        let root = isolated.root().to_path_buf();
        let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
        let inherited = isolated.sandbox().env().os_variables().clone();
        GitFixture { isolated, root, folders, inherited }
    }

    fn repo(&self) -> PathBuf {
        let repo = self.root.join("repo");
        fs::create_dir_all(&repo).unwrap();
        own(&repo);
        for args in [&["init", "-q"][..], &["commit", "-q", "--allow-empty", "-m", "one"]] {
            support::fixture_git(&self.inherited, &repo, args, &[]);
        }
        repo
    }

    fn ask(&self, context: Context, repo: &Path, args: &[&str]) -> Result<Vec<u8>, GitError> {
        output(&Request::new(Some(repo), call(context, args)?), real_git(&self.inherited).as_deref(), &self.folders, &self.inherited)
    }

    fn marker_program(&self, name: &str) -> (PathBuf, PathBuf) {
        let marker = self.root.join(format!("{name}-ran"));
        let program = self.root.join(name);
        saw_platform::sandbox::plant_program(&program, format!("#!/bin/sh\ntouch {}\n", marker.display()), 0o755).unwrap();
        (program, marker)
    }
}


#[test]
fn a_command_that_succeeds_answers_with_its_output() {
    let sandbox = GitFixture::new("answers");
    let repo = sandbox.repo();
    let head = sandbox.ask(Context::Untrusted, &repo, &["rev-parse", "--verify", "HEAD"]).unwrap();
    assert_eq!(String::from_utf8(head).unwrap().trim().len(), 40);
}

#[test]
fn a_streamed_command_reads_what_a_run_answers_and_a_refused_one_never_starts() {
    let sandbox = GitFixture::new("streams");
    let repo = sandbox.repo();
    let git = git_of(&sandbox);
    let mut streamed = Vec::new();
    git.stream(None, &Request::new(Some(&repo), REV_PARSE_REVISION.with(&["HEAD"]))).unwrap().read_to_end(&mut streamed).unwrap();
    assert_eq!(streamed, sandbox.ask(Context::Untrusted, &repo, &["rev-parse", "--verify", "HEAD"]).unwrap());
    let refused = git.stream(None, &Request::new(Some(&repo), REV_PARSE_REVISION.with(&["--output=x"])));
    assert!(matches!(refused, Err(GitError::Refused(_))));
}

#[test]
fn a_command_that_fails_is_an_error_never_an_empty_answer() {
    let sandbox = GitFixture::new("fails");
    let repo = sandbox.repo();
    let answer = sandbox.ask(Context::Untrusted, &repo, &["rev-parse", "--verify", "no-such-ref"]);
    assert!(matches!(answer, Err(GitError::Failed(_))));
}

#[test]
fn a_command_the_context_does_not_allow_is_refused_before_git_runs() {
    let sandbox = GitFixture::new("refused");
    let repo = sandbox.repo();
    assert!(matches!(sandbox.ask(Context::Untrusted, &repo, &["checkout", "-q", "HEAD"]), Err(GitError::Refused(_))));
    disown(&repo);
    assert!(matches!(sandbox.ask(Context::SawOwned, &repo, &["init", "-q"]), Err(GitError::Refused(_))));
}

#[test]
fn a_hook_the_repository_holds_never_runs() {
    let sandbox = GitFixture::new("hook");
    let repo = sandbox.repo();
    let (program, marker) = sandbox.marker_program("post-checkout");
    fs::copy(&program, repo.join(".git/hooks/post-checkout")).unwrap();
    let head = sandbox.ask(Context::Untrusted, &repo, &["rev-parse", "--verify", "HEAD"]).unwrap();
    let head = String::from_utf8(head).unwrap();
    let merged = Request::new(Some(&repo), MERGE_TREE.with(&[head.trim(), head.trim()]));
    let invocation = prepare(&merged, real_git(&sandbox.inherited).as_deref(), &sandbox.folders, &sandbox.inherited).unwrap();
    let mut hooks_setting = OsString::from("core.hooksPath=");
    hooks_setting.push(&sandbox.folders.empty_hooks);
    assert!(invocation.leading_args.contains(&hooks_setting));
    output(&merged, real_git(&sandbox.inherited).as_deref(), &sandbox.folders, &sandbox.inherited).unwrap();
    assert!(!marker.exists(), "the repository's hook ran");
}

#[test]
fn a_program_the_repository_configures_never_runs() {
    let sandbox = GitFixture::new("fsmonitor");
    let repo = sandbox.repo();
    let (program, marker) = sandbox.marker_program("fsmonitor");
    let config = repo.join(".git/config");
    let mut text = fs::read_to_string(&config).unwrap();
    text.push_str(&format!("[core]\n\tfsmonitor = {}\n\tpager = {}\n", program.display(), program.display()));
    fs::write(&config, text).unwrap();
    disown(&repo);
    sandbox.ask(Context::Untrusted, &repo, &["ls-files", "-z"]).unwrap();
    let head = sandbox.ask(Context::Untrusted, &repo, &["rev-parse", "--verify", "HEAD"]).unwrap();
    let head = String::from_utf8(head).unwrap();
    sandbox.ask(Context::Untrusted, &repo, &["show", "-s", "--format=%an%x09%ae%x09%cI%x09%s", head.trim(), "--"]).unwrap();
    assert!(!marker.exists(), "a program the repository configures ran");
}

#[test]
fn a_work_tree_file_named_as_a_diff_revision_never_runs_the_repository_s_filter() {
    let sandbox = GitFixture::new("diff-filter");
    let repo = sandbox.repo();
    let (program, marker) = sandbox.marker_program("clean");
    let named_as_an_id = "0123456789abcdef0123456789abcdef01234567";
    fs::write(repo.join(".gitattributes"), "* filter=evil\n").unwrap();
    for name in ["x", named_as_an_id] {
        fs::write(repo.join(name), "one\n").unwrap();
    }
    support::fixture_git(&sandbox.inherited, &repo, &["add", "."], &[]);
    support::fixture_git(&sandbox.inherited, &repo, &["commit", "-q", "-m", "two"], &[]);
    let head = support::fixture_git(&sandbox.inherited, &repo, &["rev-parse", "HEAD"], &[]);
    let config = repo.join(".git/config");
    let text = fs::read_to_string(&config).unwrap() + &format!("[filter \"evil\"]\n\tclean = {}\n", program.display());
    fs::write(&config, text).unwrap();
    for name in ["x", named_as_an_id] {
        fs::write(repo.join(name), "two\n").unwrap();
    }
    let index = fs::read(repo.join(".git/index")).unwrap();
    disown(&repo);
    let git = real_git(&sandbox.inherited);
    let asked = |base: &str| output(&Request::new(Some(&repo), DIFF_NAMES.with(&["AM", base, &head])), git.as_deref(), &sandbox.folders, &sandbox.inherited);
    assert!(matches!(asked("x"), Err(GitError::Refused(_))));
    assert!(asked(named_as_an_id).is_err());
    assert!(!marker.exists(), "the repository's filter ran");
    assert_eq!(fs::read(repo.join(".git/index")).unwrap(), index);
    support::fixture_git(&sandbox.inherited, &repo, &["diff", "--name-only", "x", named_as_an_id], &[]);
    assert!(marker.exists(), "the fixture's filter never runs for a path");
}

#[test]
fn a_submodule_s_diff_program_never_runs_for_a_diff_of_its_commits() {
    let sandbox = GitFixture::new("submodule-diff");
    let repo = sandbox.repo();
    let (program, marker) = sandbox.marker_program("submodule-diff");
    let sub = repo.join("sub");
    fs::create_dir_all(&sub).unwrap();
    let fixture = |folder: &Path, args: &[&str]| support::fixture_git(&sandbox.inherited, folder, args, &[]);
    fixture(&sub, &["init", "-q"]);
    fixture(&sub, &["commit", "-q", "--allow-empty", "-m", "one"]);
    fixture(&repo, &["add", "sub"]);
    fixture(&repo, &["commit", "-q", "-m", "first"]);
    let first = fixture(&repo, &["rev-parse", "HEAD"]);
    fs::write(sub.join("a.js"), "changed\n").unwrap();
    fixture(&sub, &["add", "a.js"]);
    fixture(&sub, &["commit", "-q", "-m", "two"]);
    fixture(&repo, &["add", "sub"]);
    fixture(&repo, &["commit", "-q", "-m", "second"]);
    let second = fixture(&repo, &["rev-parse", "HEAD"]);
    fixture(&repo, &["config", "diff.submodule", "diff"]);
    fixture(&sub, &["config", "diff.evil.command", &program.to_string_lossy()]);
    fs::write(sub.join(".gitattributes"), "* diff=evil\n").unwrap();
    disown(&repo);
    let mut request = Request::new(Some(&repo), DIFF_LINES_AT.with(&[&first, &second]));
    request.paths = vec![b"sub".to_vec()];
    let answer = output(&request, real_git(&sandbox.inherited).as_deref(), &sandbox.folders, &sandbox.inherited).unwrap();
    assert!(String::from_utf8_lossy(&answer).contains("+Subproject commit "), "{}", String::from_utf8_lossy(&answer));
    assert!(!marker.exists(), "the submodule's diff program ran");
    fixture(&repo, &["diff", &first, &second, "--", "sub"]);
    assert!(marker.exists(), "the fixture's submodule diff program never runs");
}

fn call(context: Context, args: &[&str]) -> Result<Call, GitError> {
    registered_call(context, &args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>())
}

fn git_of(sandbox: &GitFixture) -> Git {
    Git::new(sandbox.folders.clone(), sandbox.inherited.clone())
}

#[test]
fn a_repository_whose_configuration_would_wait_is_not_asked_and_is_recorded() {
    let sandbox = GitFixture::new("waits");
    let repo = sandbox.repo();
    disown(&repo);
    let config = repo.join(".git/config");
    fs::remove_file(&config).unwrap();
    sandbox.isolated.pipe("repo/.git/config").unwrap();
    let git = git_of(&sandbox);
    let pass = Pass::default();
    let started = std::time::Instant::now();
    for _ in 0..2 {
        let answer = git.run_in(&pass, &Request::new(Some(&repo), REV_PARSE_REVISION.with(&["HEAD"])));
        assert!(matches!(answer, Err(GitError::WouldWait(_))));
    }
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(pass.stalled().len(), 2);
    assert!(pass.stalled()[0].starts_with("git rev-parse was not run"));
}

#[test]
fn a_recording_keeps_what_its_own_work_did_not_run() {
    let sandbox = GitFixture::new("waits-recorded");
    let repo = sandbox.repo();
    disown(&repo);
    fs::remove_file(repo.join(".git/config")).unwrap();
    sandbox.isolated.pipe("repo/.git/config").unwrap();
    let git = git_of(&sandbox);
    let pass = Pass::default();
    let ask = |args: &[&str]| git.run_in(&pass, &Request::new(Some(&repo), call(Context::Untrusted, args).unwrap())).is_err();
    assert!(ask(&["log", "--merges", "--branches", "--tags", "--remotes", "--diff-merges=first-parent", "--name-only", "--format=%x01%H"]));
    let ((inner, asked), outer) = stalls_recorded(|| {
        assert!(ask(&["rev-parse", "--verify", "HEAD"]));
        stalls_recorded(|| ask(&["ls-files", "-z"]))
    });
    assert!(inner);
    let said = |sub: &str| format!("git {sub} was not run: every git command would wait on the configuration of {}", repo.display());
    assert_eq!(outer, [said("rev-parse")]);
    assert_eq!(asked, [said("ls-files")]);
    assert_eq!(pass.stalled(), [said("log"), said("rev-parse"), said("ls-files")]);
    assert!(stalls_recorded(|| ()).1.is_empty());
}

#[test]
fn an_ordinary_repository_is_asked_within_a_pass() {
    let sandbox = GitFixture::new("ordinary");
    let repo = sandbox.repo();
    disown(&repo);
    let pass = Pass::default();
    let answer = git_of(&sandbox).run_in(&pass, &Request::new(Some(&repo), REV_PARSE_REVISION.with(&["HEAD"])));
    assert!(answer.unwrap().succeeded());
    assert!(pass.stalled().is_empty());
}

#[test]
fn z_output_splits_into_its_records() {
    assert_eq!(records(b"a\0b c\0"), vec![&b"a"[..], &b"b c"[..]]);
    assert!(records(b"").is_empty());
}

#[test]
fn a_script_that_stands_for_git_is_named_and_finds_the_real_git_past_a_marked_standin() {
    let sandbox = GitFixture::new("script-for-git");
    let (script, _) = sandbox.marker_program("git");
    let marked = sandbox.isolated.folder("marked").unwrap();
    saw_platform::programs::placed_copy::turn_on_in(&marked).unwrap();
    let mut inherited = sandbox.inherited.clone();
    let real = real_git(&inherited).unwrap().parent().unwrap().to_path_buf();
    inherited.insert("PATH".into(), std::env::join_paths([&marked, &sandbox.root, &real]).unwrap());
    let repo = sandbox.repo();
    let asked = Request::new(Some(&repo), call(Context::Untrusted, &["rev-parse", "--verify", "HEAD"]).unwrap());
    let env_for = |git: &Path| prepare(&asked, Some(git), &sandbox.folders, &inherited).unwrap().env;
    let env = env_for(&script);
    assert_eq!(env[&OsString::from(HANDED_OVER_TO)], script.as_os_str());
    assert_eq!(env[&OsString::from("PATH")], std::env::join_paths([&real, &sandbox.root]).unwrap(), "the script's folder comes last");
    assert!(!env_for(&real_git(&sandbox.inherited).unwrap()).contains_key(&OsString::from(HANDED_OVER_TO)));
}
