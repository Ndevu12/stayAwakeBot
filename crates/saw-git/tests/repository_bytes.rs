//! Tests that a repository, and saw's hooks folder, whose names are not UTF-8 reach git unchanged,
//! that a repository named like an option stays a folder, and that an empty repository path is
//! refused.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use saw_git::{self as git, own, Context, Folders, Git, GitError, Pass, Request};
use saw_platform::sandbox::Isolated;

const NOT_UTF8_NAME: &[u8] = b"caf\xe9-\xff-repo";

struct Places {
    _isolated: Isolated,
    git: Git,
    repo: PathBuf,
}

impl Places {
    fn new(name: &str) -> Places {
        let isolated = Isolated::new(name).unwrap();
        let hooks = isolated.folder("hooks").unwrap().join(OsStr::from_bytes(b"hooks-\xfe"));
        fs::create_dir_all(&hooks).unwrap();
        let folders = Folders { empty_hooks: hooks, neutral: isolated.folder("neutral/dir").unwrap() };
        let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
        let repo = isolated.folder("repos").unwrap().join(OsStr::from_bytes(NOT_UTF8_NAME));
        fs::create_dir_all(&repo).unwrap();
        let places = Places { _isolated: isolated, git, repo };
        places.saw_owned(&["init", "-q"]);
        places.saw_owned(&["config", "saw.marker", "reached"]);
        places.saw_owned(&["commit", "-q", "--allow-empty", "-m", "one"]);
        places
    }

    fn saw_owned(&self, args: &[&str]) {
        own(&self.repo);
        let mut env = self.git.inherited.clone();
        for (key, value) in [("GIT_AUTHOR_NAME", "t"), ("GIT_AUTHOR_EMAIL", "t@example.invalid"),
                             ("GIT_COMMITTER_NAME", "t"), ("GIT_COMMITTER_EMAIL", "t@example.invalid")] {
            env.insert(key.into(), value.into());
        }
        let mut request = Request::new(Context::SawOwned, Some(&self.repo), args);
        request.env = Some(&env);
        self.git.output(&request).unwrap();
    }

    fn answer(&self, context: Context, args: &[&str]) -> Vec<u8> {
        let request = Request::new(context, Some(&self.repo), args);
        let done = self.git.run_in(&Pass::default(), &request).unwrap();
        assert!(done.succeeded(), "{}", String::from_utf8_lossy(&done.stderr));
        done.stdout
    }
}

fn first_line(output: &[u8]) -> &[u8] {
    output.split(|byte| *byte == b'\n').next().unwrap_or_default()
}

#[test]
fn the_repository_reaches_git_as_its_own_bytes_after_a_separate_dash_c() {
    let places = Places::new("repository-bytes-prepared");
    let request = Request::new(Context::Untrusted, Some(&places.repo), &["rev-parse", "--show-toplevel"]);
    let invocation = git::prepare(&request, places.git.program.as_deref(), &places.git.folders, &places.git.inherited).unwrap();
    assert_eq!(invocation.leading_args[..2], [OsString::from("-C"), places.repo.as_os_str().to_os_string()]);
}

#[test]
fn a_repository_whose_name_is_not_utf8_answers_status_rev_parse_and_config() {
    let places = Places::new("repository-bytes-answers");
    assert_eq!(first_line(&places.answer(Context::Untrusted, &["rev-parse", "--show-toplevel"])), places.repo.as_os_str().as_bytes());
    assert_eq!(places.answer(Context::SawOwned, &["status", "--porcelain"]), b"");
    assert_eq!(first_line(&places.answer(Context::Untrusted, &["config", "--get", "saw.marker"])), b"reached");
}

#[test]
fn a_hooks_folder_whose_name_is_not_utf8_reaches_git_unchanged() {
    let places = Places::new("repository-bytes-hooks");
    let request = Request::new(Context::Untrusted, Some(&places.repo), &["rev-parse", "--show-toplevel"]);
    let invocation = git::prepare(&request, places.git.program.as_deref(), &places.git.folders, &places.git.inherited).unwrap();
    let mut hooks_setting = b"core.hooksPath=".to_vec();
    hooks_setting.extend_from_slice(places.git.folders.empty_hooks.as_os_str().as_bytes());
    assert_eq!(invocation.leading_args[2..4], [OsString::from("-c"), OsStr::from_bytes(&hooks_setting).to_os_string()]);
    assert_eq!(first_line(&places.answer(Context::Untrusted, &["rev-parse", "--show-toplevel"])), places.repo.as_os_str().as_bytes());
}

#[test]
fn a_repository_named_like_an_option_stays_a_folder() {
    let places = Places::new("repository-like-an-option");
    let like_an_option = Path::new("--version");
    let request = Request::new(Context::Untrusted, Some(like_an_option), &["rev-parse", "--show-toplevel"]);
    let invocation = git::prepare(&request, places.git.program.as_deref(), &places.git.folders, &BTreeMap::new()).unwrap();
    assert_eq!(invocation.leading_args[..2], [OsString::from("-C"), OsString::from("--version")]);
    match places.git.run(&request) {
        Ok(done) => {
            assert!(!done.succeeded());
            assert!(!String::from_utf8_lossy(&done.stdout).contains("git version"));
        }
        Err(error) => assert!(matches!(error, GitError::NotRun(_)), "{error}"),
    }
}

#[test]
fn an_empty_repository_path_is_refused() {
    let places = Places::new("repository-empty");
    let request = Request::new(Context::Untrusted, Some(Path::new("")), &["rev-parse", "--show-toplevel"]);
    let prepared = git::prepare(&request, places.git.program.as_deref(), &places.git.folders, &BTreeMap::new());
    assert!(matches!(prepared, Err(GitError::Refused(_))), "{prepared:?}");
    assert!(matches!(places.git.run(&request), Err(GitError::Refused(_))));
}
