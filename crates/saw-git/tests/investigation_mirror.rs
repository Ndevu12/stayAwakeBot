//! Tests the git calls an investigation's collection makes: a bare mirror with hooks off, commit
//! fetches fifty to a fetch with a refused one retried id by id, and the recovery calls' words.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use saw_git::calls::{CLONE_GITHUB_MIRROR, FETCH_GITHUB_COMMITS};
use saw_git::mirror_recovery::{branches_held, bundle_every_ref, commits_held, pin_recovered, reached_by_branches_and_pull_refs};
use saw_git::remote::{GitRunner, GithubCloner, Transport};
use saw_git::{Folders, GitError, Request, is_owned, prepare};
use saw_platform::programs::{Finished, Invocation};
use saw_platform::sandbox::Isolated;

const SLUG: &str = "your-org/your-repo";
const HTTPS_URL: &str = "https://github.com/your-org/your-repo.git";
const UNSERVED: &str = "dddddddddddddddddddddddddddddddddddddddd";

/// Runs no git: prepares each request the way git would receive it, keeps its words, input and
/// whether its repository was owned, and answers by the rule given.
struct Answering {
    inherited: BTreeMap<OsString, OsString>,
    folders: Folders,
    succeeds: fn(&[String]) -> bool,
    seen: Mutex<Vec<(Vec<String>, Option<Vec<u8>>, bool)>>,
}

impl GitRunner for Answering {
    fn run(&self, request: &Request<'_>) -> Result<Finished, GitError> {
        let invocation = prepare(request, Some(Path::new("/usr/bin/git")), &self.folders, &self.inherited)?;
        let said = words(&invocation);
        let code = if (self.succeeds)(&said) { 0 } else { 128 };
        self.seen.lock().unwrap().push((said, request.stdin.clone(), request.repo.is_some_and(is_owned)));
        Ok(Finished { code: Some(code), stdout: Vec::new(), stderr: Vec::new() })
    }

    fn inherited(&self) -> &BTreeMap<OsString, OsString> {
        &self.inherited
    }
}

fn answering(isolated: &Isolated, succeeds: fn(&[String]) -> bool) -> Answering {
    let inherited = isolated.sandbox().env().os_variables().clone();
    let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
    Answering { inherited, folders, succeeds, seen: Mutex::new(Vec::new()) }
}

fn run_folder(isolated: &Isolated) -> PathBuf {
    isolated.sandbox().scratch().new_dir("an investigation", None).unwrap().join("repo.git")
}

fn words(invocation: &Invocation) -> Vec<String> {
    invocation.arguments().map(|word| word.to_string_lossy().into_owned()).collect()
}

/// Gives the words from the subcommand on.
fn from<'a>(said: &'a [String], subcommand: &str) -> &'a [String] {
    &said[said.iter().position(|word| word == subcommand).unwrap()..]
}

fn commit_id(index: usize) -> String {
    format!("{index:040x}")
}

#[test]
fn a_mirror_clone_is_bare_holds_every_ref_and_runs_no_hooks() {
    let isolated = Isolated::new("investigation-mirror-clone").unwrap();
    let runner = answering(&isolated, |_| true);
    let mirror = run_folder(&isolated);
    assert!(GithubCloner::new(&runner, None).mirror_into(SLUG, &mirror));
    let seen = runner.seen.lock().unwrap();
    let expected = ["clone", "--quiet", "--mirror", "--config", "core.hooksPath=/dev/null", "--", HTTPS_URL, &*mirror.to_string_lossy()];
    assert_eq!(from(&seen[0].0, "clone"), expected);
    let hooks = format!("core.hooksPath={}", runner.folders.empty_hooks.display());
    assert!(seen[0].0.contains(&hooks), "{:?}", seen[0].0);
}

#[test]
fn commits_are_fetched_fifty_to_a_fetch_and_a_refused_fetch_is_retried_one_by_one() {
    let isolated = Isolated::new("investigation-commit-fetch").unwrap();
    let runner = answering(&isolated, |said| !said.iter().any(|word| word == UNSERVED));
    let mirror = run_folder(&isolated);
    let mut commits: Vec<String> = (1..=51).map(commit_id).collect();
    commits.insert(7, UNSERVED.to_string());
    GithubCloner::new(&runner, None).over(&[Transport::Https]).fetch_commits_into(SLUG, &mirror, &commits);
    let seen = runner.seen.lock().unwrap();
    let fetched: Vec<Vec<String>> = seen.iter().map(|(said, _, _)| from(said, "fetch")[5..].to_vec()).collect();
    assert_eq!(fetched.len(), 1 + 50 + 1);
    assert_eq!(fetched[0], commits[..50]);
    assert!(fetched[1..51].iter().zip(&commits[..50]).all(|(asked, commit)| asked == std::slice::from_ref(commit)));
    assert_eq!(fetched[51], commits[50..]);
    assert_eq!(from(&seen[0].0, "fetch")[..5], ["fetch", "--quiet", "--no-tags", "--", HTTPS_URL]);
    assert!(seen.iter().all(|(_, _, owned)| *owned) && !is_owned(&mirror));
}

#[test]
fn the_recovery_calls_ask_the_mirror_in_their_registered_words() {
    let isolated = Isolated::new("investigation-recovery-words").unwrap();
    let runner = answering(&isolated, |_| true);
    let mirror = run_folder(&isolated);
    let bundle = isolated.folder("evidence").unwrap().join("your-repo.bundle");
    let ids = vec![commit_id(1), commit_id(2)];
    assert!(commits_held(&runner, &mirror, &ids).unwrap().is_empty());
    assert!(reached_by_branches_and_pull_refs(&runner, &mirror).unwrap().is_empty());
    pin_recovered(&runner, &mirror, &ids).unwrap();
    assert!(branches_held(&runner, &mirror).unwrap().is_empty());
    bundle_every_ref(&runner, &mirror, &bundle).unwrap();
    let seen = runner.seen.lock().unwrap();
    assert_eq!(from(&seen[0].0, "cat-file"), ["cat-file", "--batch-check"]);
    assert_eq!(seen[0].1.as_deref(), Some(format!("{}\n{}\n", ids[0], ids[1]).as_bytes()));
    assert_eq!(from(&seen[1].0, "rev-list"), ["rev-list", "--branches", "--glob=refs/pull/*", "--"]);
    assert_eq!(from(&seen[2].0, "for-each-ref"), ["for-each-ref", "--format=%(refname) %(objectname)", "--", "refs/recovered/"]);
    assert_eq!(from(&seen[3].0, "update-ref"), ["update-ref", "--stdin"]);
    let pins = format!("create refs/recovered/{0} {0}\ncreate refs/recovered/{1} {1}\n", ids[0], ids[1]);
    assert_eq!(seen[3].1.as_deref(), Some(pins.as_bytes()));
    assert_eq!(from(&seen[4].0, "for-each-ref"), ["for-each-ref", "--format=%(refname) %(objectname)", "--", "refs/heads/"]);
    assert_eq!(from(&seen[5].0, "bundle"), ["bundle", "create", "--", &*bundle.to_string_lossy(), "--all"]);
}

#[test]
fn the_mirror_and_the_commit_fetch_take_only_a_github_address_and_whole_commit_ids() {
    let isolated = Isolated::new("investigation-mirror-slots").unwrap();
    let runner = answering(&isolated, |_| true);
    let mirror = run_folder(&isolated);
    let destination = mirror.to_string_lossy().into_owned();
    let prepared = |request: Request<'_>| prepare(&request, Some(Path::new("/usr/bin/git")), &runner.folders, &runner.inherited);
    for address in ["https://example.invalid/your-org/your-repo.git", "https://x-access-token:secret@github.com/your-org/your-repo.git", "--upload-pack=touch"] {
        assert!(matches!(prepared(Request::new(None, CLONE_GITHUB_MIRROR.with(&[address, &destination]))), Err(GitError::Refused(_))), "{address}");
        assert!(matches!(prepared(Request::new(None, FETCH_GITHUB_COMMITS.with(&[address, UNSERVED]))), Err(GitError::Refused(_))), "{address}");
    }
    for commit in ["HEAD", "--upload-pack=touch", "refs/heads/main"] {
        assert!(matches!(prepared(Request::new(None, FETCH_GITHUB_COMMITS.with(&[HTTPS_URL, commit]))), Err(GitError::Refused(_))), "{commit}");
    }
    assert!(prepared(Request::new(None, CLONE_GITHUB_MIRROR.with(&[HTTPS_URL, &destination]))).is_ok());
}
