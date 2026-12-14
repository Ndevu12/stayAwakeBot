//! Tests for telling whether a place lies inside a git repository.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

use saw_git::inside_a_repository::*;
use saw_git::{self as git, own, Context, Folders, Git, GitError, Notice, Pass, Request};
use saw_platform::sandbox::Isolated;

struct Places {
    isolated: Isolated,
    git: Git,
}

impl Places {
    fn new(name: &str) -> Places {
        let isolated = Isolated::new(name).unwrap();
        let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
        let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
        Places { isolated, git }
    }

    fn folder(&self, relative: &str) -> PathBuf {
        self.isolated.folder(relative).unwrap()
    }

    fn make_git(&self, repo: &Path, args: &[&str]) {
        own(repo);
        let mut env = self.git.inherited.clone();
        for (key, value) in [("GIT_AUTHOR_NAME", "t"), ("GIT_AUTHOR_EMAIL", "t@example.invalid"),
                             ("GIT_COMMITTER_NAME", "t"), ("GIT_COMMITTER_EMAIL", "t@example.invalid")] {
            env.insert(key.into(), value.into());
        }
        let mut request = Request::new(Context::SawOwned, Some(repo), args);
        request.env = Some(&env);
        self.git.output(&request).unwrap();
    }

    fn work_tree(&self, relative: &str) -> PathBuf {
        let repo = self.folder(relative);
        self.make_git(&repo, &["init", "-q"]);
        self.make_git(&repo, &["commit", "-q", "--allow-empty", "-m", "one"]);
        repo
    }

    fn inside(&self, place: &Path) -> bool {
        lies_inside_a_repository(&self.git, None, place)
    }

    fn with_git(&self, script: &str) -> Git {
        let program = self.isolated.file("bin/git", format!("#!/bin/sh\n{script}\n").as_bytes()).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        Git { program: Some(program), ..self.git.clone() }
    }
}

#[test]
fn a_work_tree_and_a_path_not_made_inside_it_lie_inside() {
    let places = Places::new("work-tree");
    let repo = places.work_tree("repo");
    assert!(places.inside(&repo));
    assert!(places.inside(&repo.join("a/b/not-made.json")));
}

#[test]
fn a_plain_folder_and_a_path_not_made_in_it_lie_outside() {
    let places = Places::new("plain");
    let plain = places.folder("plain");
    assert!(!places.inside(&plain));
    assert!(!places.inside(&plain.join("not/yet/made.json")));
    assert_eq!(nearest_existing_folder(&plain.join("not/yet/made.json")), plain);
}

#[test]
fn a_linked_work_tree_and_its_git_folder_lie_inside() {
    let places = Places::new("linked");
    let repo = places.work_tree("repo");
    places.make_git(&repo, &["worktree", "add", "-q", "../linked"]);
    let linked = places.isolated.root().join("linked");
    assert!(fs::symlink_metadata(linked.join(".git")).unwrap().is_file());
    assert!(places.inside(&linked));
    let git_folder = repo.join(".git/worktrees/linked");
    assert!(marks_a_repository(&git_folder));
    assert!(places.inside(&git_folder));
}

#[test]
fn a_bare_repository_and_a_git_folder_lie_inside() {
    let places = Places::new("bare");
    let bare = places.folder("bare.git");
    places.make_git(&bare, &["init", "-q", "--bare"]);
    assert!(marks_a_repository(&bare));
    assert!(places.inside(&bare));
    let repo = places.work_tree("repo");
    assert!(places.inside(&repo.join(".git")));
}

#[test]
fn an_entry_git_does_not_accept_still_marks_a_repository() {
    let places = Places::new("planted");
    let empty = places.folder("empty/.git");
    let dangling = places.folder("dangling");
    symlink(dangling.join("nowhere"), dangling.join(".git")).unwrap();
    let unfinished = places.folder("unfinished");
    for name in ["objects", "refs"] {
        places.folder(&format!("unfinished/{name}"));
    }
    places.isolated.file("unfinished/HEAD", b"not a reference\n").unwrap();
    let half = places.folder("half");
    places.isolated.file("half/HEAD", b"").unwrap();
    places.isolated.file("half/commondir", b"").unwrap();
    for folder in [empty.parent().unwrap(), dangling.as_path(), unfinished.as_path(), half.as_path()] {
        assert!(marks_a_repository(folder), "{}", folder.display());
        assert!(places.inside(&folder.join("record.json")), "{}", folder.display());
    }
    places.isolated.file("lone/HEAD", b"").unwrap();
    assert!(!marks_a_repository(&places.folder("lone")));
}

#[test]
fn an_entry_that_cannot_be_looked_at_counts_as_a_marker() {
    let places = Places::new("shut");
    let shut = places.folder("shut");
    fs::set_permissions(&shut, fs::Permissions::from_mode(0o600)).unwrap();
    let looked = fs::symlink_metadata(shut.join(".git"));
    let marked = marks_a_repository(&shut);
    let inside = places.inside(&shut.join("below/record.json"));
    fs::set_permissions(&shut, fs::Permissions::from_mode(0o755)).unwrap();
    if looked.as_ref().is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied) {
        assert!(marked);
        assert!(inside);
    }
}

#[test]
fn a_link_from_outside_into_a_repository_lies_inside() {
    let places = Places::new("link");
    let repo = places.work_tree("repo");
    let sub = places.folder("repo/sub");
    let outside = places.folder("outside");
    symlink(&sub, outside.join("into")).unwrap();
    assert!(places.inside(&outside.join("into")));
    assert!(places.inside(&outside.join("into/not-made.json")));
    assert!(!places.inside(&outside));
    assert!(places.inside(&repo));
}

#[test]
fn git_missing_or_failing_answers_inside() {
    let places = Places::new("no-git");
    let plain = places.folder("plain");
    assert!(lies_inside_a_repository(&Git { program: None, ..places.git.clone() }, None, &plain));
    assert!(lies_inside_a_repository(&places.with_git("echo 'fatal: something else' >&2; exit 1"), None, &plain));
    assert!(lies_inside_a_repository(&places.with_git("kill -9 $$"), None, &plain));
    assert!(lies_inside_a_repository(&places.with_git("exit 0"), None, &plain));
    let says_not_a_repository = "echo 'fatal: not a git repository (or any of the parent directories): .git' >&2; exit 128";
    assert!(!lies_inside_a_repository(&places.with_git(says_not_a_repository), None, &plain));
}

#[test]
fn git_is_asked_with_messages_untranslated_and_the_search_crossing_filesystems() {
    let places = Places::new("asking");
    let plain = places.folder("plain");
    for (inherited_value, spelled) in [(None, "1"), (Some("1"), "true"), (Some("true"), "1")] {
        let mut inherited: BTreeMap<OsString, OsString> = places.git.inherited.clone();
        inherited.insert(MESSAGE_LANGUAGE.into(), "fr".into());
        inherited.insert("LC_ALL".into(), "fr_FR.UTF-8".into());
        if let Some(value) = inherited_value {
            inherited.insert(ACROSS_FILESYSTEMS.into(), value.into());
        }
        let asking = asking_from_anywhere(&inherited);
        assert_eq!(asking.get(OsStr::new(MESSAGE_LANGUAGE)), None);
        assert_eq!(asking.get(OsStr::new("LC_ALL")).and_then(|value| value.to_str()), Some("C"));
        assert_eq!(asking.get(OsStr::new(ACROSS_FILESYSTEMS)).and_then(|value| value.to_str()), Some(spelled));
        let program = places.git.program.as_deref();
        let invocation = git::prepare(&repository_question(&plain, &asking), program, &places.git.folders, &inherited).unwrap();
        assert_eq!(invocation.env.get(OsStr::new(ACROSS_FILESYSTEMS)).and_then(|value| value.to_str()), Some(spelled));
        assert_eq!(invocation.env.get(OsStr::new(MESSAGE_LANGUAGE)), None);
        assert_eq!(&invocation.args[invocation.args.len() - ASKED.len()..], ASKED);
        assert_eq!(invocation.leading_args[..2], [std::ffi::OsString::from("-C"), plain.as_os_str().to_os_string()]);
    }
}

#[test]
fn a_repository_whose_settings_would_make_git_wait_is_answered_inside_at_once_within_a_pass() {
    let places = Places::new("waits");
    let repo = places.work_tree("repo");
    fs::remove_file(repo.join(".git/config")).unwrap();
    places.isolated.pipe("repo/.git/config").unwrap();
    let pass = Pass::default();
    let started = std::time::Instant::now();
    assert!(lies_inside_a_repository(&places.git, Some(&pass), &repo));
    assert!(lies_inside_a_repository(&places.git, Some(&pass), &repo.join("not/made.json")));
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    assert!(pass.answers().is_empty() && pass.stalled().is_empty());
}

#[test]
fn the_question_is_asked_within_the_pass_it_is_given() {
    let places = Places::new("within");
    let plain = places.folder("plain");
    let pass = Pass::default();
    assert!(!lies_inside_a_repository(&places.git, Some(&pass), &plain.join("not/made.json")));
    assert_eq!(pass.answers().into_iter().collect::<Vec<_>>(), vec![(fs::canonicalize(&plain).unwrap(), false)]);
    assert!(pass.stalled().is_empty());
}

#[test]
fn git_missing_or_refused_carries_the_sentence_main_says() {
    let places = Places::new("notices");
    let plain = places.folder("plain");
    let missing = placement_of(&Git { program: None, ..places.git.clone() }, None, &plain);
    let Placement::Unanswered(error) = missing else { panic!("{missing:?}") };
    let said = "saw: no git was found on PATH apart from a git stand-in, so saw ran no git command.";
    assert_eq!(error.notice(), Some(Notice { sentence: said.into(), once_per_run: true }));
    let failing = placement_of(&places.with_git("echo 'fatal: something else' >&2; exit 1"), None, &plain);
    assert!(matches!(&failing, Placement::Unanswered(GitError::Failed(_))));
    let Placement::Unanswered(error) = failing else { unreachable!() };
    assert_eq!(error.notice(), None);
    let refused = places.git.run(&Request::new(Context::Untrusted, Some(&plain), &["checkout", "x"])).unwrap_err();
    let GitError::Refused(message) = &refused else { panic!("{refused:?}") };
    let sentence = format!("saw: {message} — this is a defect in saw; please report it");
    assert_eq!(refused.notice(), Some(Notice { sentence, once_per_run: false }));
}
