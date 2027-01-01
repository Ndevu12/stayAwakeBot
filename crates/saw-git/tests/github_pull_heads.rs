//! Tests that a whole clone fetches every pull-request head into the clone with hooks off, says when
//! the fetch failed, that the fetch takes only a GitHub address, and that a head never replaces a
//! branch of the same name.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use saw_git::calls::FETCH_GITHUB_PULL_HEADS;
use saw_git::remote::{GitRunner, GithubCloner, WholeClone};
use saw_git::{Folders, GitError, Request, is_owned, prepare};
use saw_platform::programs::{Finished, Invocation};
use saw_platform::sandbox::Isolated;

mod support;

const SLUG: &str = "your-org/your-repo";
const HTTPS_URL: &str = "https://github.com/your-org/your-repo.git";
const PULL_HEADS: &str = "+refs/pull/*/head:refs/remotes/saw-pull/*";

/// Runs no git: prepares each request the way git would receive it, keeps it with whether its
/// repository was owned, and answers each subcommand as told.
struct Answering {
    inherited: BTreeMap<OsString, OsString>,
    folders: Folders,
    succeeds: fn(&str) -> bool,
    seen: Mutex<Vec<(Invocation, bool)>>,
}

impl GitRunner for Answering {
    fn run(&self, request: &Request<'_>) -> Result<Finished, GitError> {
        let invocation = prepare(request, Some(Path::new("/usr/bin/git")), &self.folders, &self.inherited)?;
        let subcommand = request.call.shape().subcommand();
        let code = if (self.succeeds)(subcommand) { 0 } else { 128 };
        self.seen.lock().unwrap().push((invocation, request.repo.is_some_and(is_owned)));
        Ok(Finished { code: Some(code), stdout: Vec::new(), stderr: Vec::new() })
    }

    fn inherited(&self) -> &BTreeMap<OsString, OsString> {
        &self.inherited
    }
}

fn answering(isolated: &Isolated, succeeds: fn(&str) -> bool) -> Answering {
    let inherited = isolated.sandbox().env().os_variables().clone();
    let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
    Answering { inherited, folders, succeeds, seen: Mutex::new(Vec::new()) }
}

fn destination(isolated: &Isolated) -> PathBuf {
    isolated.sandbox().scratch().new_dir("a remote scan", None).unwrap().join("repo")
}

fn words(invocation: &Invocation) -> Vec<String> {
    invocation.arguments().map(|word| word.to_string_lossy().into_owned()).collect()
}

#[test]
fn a_whole_clone_then_fetches_every_pull_request_head_into_the_clone_with_hooks_off() {
    let isolated = Isolated::new("github-pull-heads").unwrap();
    let runner = answering(&isolated, |_| true);
    let clone = destination(&isolated);
    assert_eq!(GithubCloner::new(&runner, None).clone_whole_with_pull_heads(SLUG, &clone), Some(WholeClone { pull_heads_read: true }));
    let seen = runner.seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    let cloned = words(&seen[0].0);
    let at = cloned.iter().position(|word| word == "clone").unwrap();
    assert_eq!(&cloned[at..at + 5], ["clone", "--quiet", "--config", "core.hooksPath=/dev/null", "--"]);
    let (fetch, owned) = &seen[1];
    let fetched = words(fetch);
    let at = fetched.iter().position(|word| word == "fetch").unwrap();
    assert_eq!(&fetched[at..], ["fetch", "--quiet", "--no-tags", "--", HTTPS_URL, PULL_HEADS]);
    let hooks = format!("core.hooksPath={}", runner.folders.empty_hooks.display());
    assert!(fetched[..at].contains(&hooks), "{fetched:?}");
    assert!(fetched[..at].windows(2).any(|pair| pair == ["-C", &*clone.to_string_lossy()]) || fetch.cwd.as_deref() == Some(clone.as_path()), "{fetch:?}");
    assert!(*owned && !is_owned(&clone));
}

#[test]
fn a_refused_fetch_keeps_the_clone_and_says_the_pull_request_heads_were_not_fetched() {
    let isolated = Isolated::new("github-pull-heads-refused").unwrap();
    let runner = answering(&isolated, |subcommand| subcommand == "clone");
    let clone = destination(&isolated);
    assert_eq!(GithubCloner::new(&runner, None).clone_whole_with_pull_heads(SLUG, &clone), Some(WholeClone { pull_heads_read: false }));
    let fetches = runner.seen.lock().unwrap().iter().filter(|(invocation, _)| words(invocation).contains(&"fetch".to_string())).count();
    assert_eq!(fetches, 2);
    assert!(!is_owned(&clone));
}

#[test]
fn no_fetch_runs_when_no_clone_succeeded() {
    let isolated = Isolated::new("github-pull-heads-no-clone").unwrap();
    let runner = answering(&isolated, |_| false);
    assert_eq!(GithubCloner::new(&runner, None).clone_whole_with_pull_heads(SLUG, &destination(&isolated)), None);
    assert!(runner.seen.lock().unwrap().iter().all(|(invocation, _)| words(invocation).contains(&"clone".to_string())));
}

#[test]
fn the_fetch_takes_only_a_github_address() {
    let isolated = Isolated::new("github-pull-heads-slots").unwrap();
    let runner = answering(&isolated, |_| true);
    let prepared = |address: &str| prepare(&Request::new(None, FETCH_GITHUB_PULL_HEADS.with(&[address])), Some(Path::new("/usr/bin/git")), &runner.folders, &runner.inherited);
    for address in ["https://example.invalid/your-org/your-repo.git", "https://x-access-token:secret@github.com/your-org/your-repo.git", "--upload-pack=touch"] {
        assert!(matches!(prepared(address), Err(GitError::Refused(_))), "{address}");
    }
    for address in [HTTPS_URL, "git@github.com:your-org/your-repo.git"] {
        assert!(prepared(address).is_ok(), "{address}");
    }
}

#[test]
fn a_pull_request_head_lands_beside_a_branch_of_the_same_name() {
    let isolated = Isolated::new("github-pull-heads-beside-branches").unwrap();
    let inherited = isolated.sandbox().env().os_variables().clone();
    let git = |folder: &Path, args: &[&str]| support::fixture_git(&inherited, folder, args, &[]);
    let remote = isolated.folder("remote").unwrap();
    git(&remote, &["init", "-q", "-b", "main"]);
    git(&remote, &["commit", "-q", "--allow-empty", "-m", "start"]);
    git(&remote, &["checkout", "-q", "-b", "pull/12"]);
    git(&remote, &["commit", "-q", "--allow-empty", "-m", "only on the branch"]);
    let branch_only = git(&remote, &["rev-parse", "HEAD"]);
    git(&remote, &["checkout", "-q", "main"]);
    git(&remote, &["commit", "-q", "--allow-empty", "-m", "only on the pull request"]);
    let pull_head = git(&remote, &["rev-parse", "HEAD"]);
    git(&remote, &["update-ref", "refs/pull/12/head", &pull_head]);
    git(&remote, &["reset", "-q", "--hard", "HEAD~1"]);
    let parent = isolated.folder("clones").unwrap();
    git(&parent, &["clone", "-q", "--", &remote.to_string_lossy(), "clone"]);
    let clone = parent.join("clone");
    git(&clone, &["fetch", "-q", "--no-tags", "--", &remote.to_string_lossy(), PULL_HEADS]);
    let reachable = git(&clone, &["rev-list", "--all"]);
    assert!(reachable.lines().any(|line| line == branch_only), "the branch's own commit is lost");
    assert!(reachable.lines().any(|line| line == pull_head), "the pull request's head is missing");
}
