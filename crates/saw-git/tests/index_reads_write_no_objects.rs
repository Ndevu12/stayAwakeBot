//! A call that reads a repository's index leaves the repository's objects as they were, and still
//! lists every file it tracks.

mod support;
#[path = "support/ordinary_paths.rs"]
mod ordinary_paths;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use saw_git::calls::{ALL, LS_FILES_STAGE};
use saw_git::{Context, Folders, Git, GitError, Request, prepare};
use saw_platform::sandbox::Isolated;
use support::fixture_git;
use ordinary_paths::{folder_in, git_in};

const TRACKED: [&str; 6] = ["d0/f.js", "d1/f.js", "d2/f.js", "d3/f.js", "lib/f.js", "lib/n.js"];

/// Count the files a repository's object folder holds.
fn objects_held(repo: &Path) -> usize {
    let mut folders = vec![repo.join(".git/objects")];
    let mut count = 0;
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(&folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() { folders.push(path) } else { count += 1 }
        }
    }
    count
}

/// Make a sparse checkout with a sparse index and one new staged file, in a folder made from another repository when one is given.
fn sparse_with_a_staged_file(isolated: &Isolated, name: &str, borrowing_from: Option<&Path>) -> PathBuf {
    let inherited = isolated.sandbox().env().os_variables().clone();
    let repo = folder_in(isolated, name);
    let git = |args: &[&str]| fixture_git(&inherited, &repo, args, &[]);
    match borrowing_from {
        Some(source) => {
            fixture_git(&inherited, repo.parent().unwrap(), &["clone", "-q", "--shared", &source.to_string_lossy(), &repo.to_string_lossy()], &[]);
        }
        None => {
            git(&["init", "-q", "-b", "main"]);
            for folder in ["lib", "d0", "d1", "d2", "d3"] {
                fs::create_dir_all(repo.join(folder)).unwrap();
                fs::write(repo.join(folder).join("f.js"), folder).unwrap();
            }
            git(&["add", "-A"]);
            git(&["-c", "commit.gpgsign=false", "commit", "-q", "-m", "first"]);
        }
    }
    git(&["sparse-checkout", "init", "--cone", "--sparse-index"]);
    git(&["sparse-checkout", "set", "lib", "d1"]);
    fs::write(repo.join("lib/n.js"), "new\n").unwrap();
    git(&["add", "lib/n.js"]);
    repo
}

/// List the paths a repository's index tracks, as saw reads them.
fn tracked_paths(git: &Git, repo: &Path) -> Vec<String> {
    let listed = git.output(&Request::new(Some(repo), LS_FILES_STAGE.call())).unwrap();
    listed.split(|byte| *byte == 0).filter(|entry| !entry.is_empty()).map(|entry| {
        let entry = String::from_utf8_lossy(entry);
        entry.split_once('\t').unwrap().1.to_string()
    }).collect()
}

/// Name the object folders saw made for its calls that are still in the sandbox's temporary folder.
fn object_folders_left(isolated: &Isolated) -> Vec<String> {
    let temp = isolated.sandbox().env().os_variables().get(std::ffi::OsStr::new("TMPDIR")).map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    fs::read_dir(temp).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).filter(|name| name.starts_with("saw-objects-")).collect()
}

#[test]
fn listing_a_sparse_index_writes_no_object_into_the_repository() {
    let isolated = Isolated::new("index-read-no-objects").unwrap();
    let repo = sparse_with_a_staged_file(&isolated, "repo", None);
    let before = objects_held(&repo);
    assert_eq!(tracked_paths(&git_in(&isolated), &repo), TRACKED);
    assert_eq!(objects_held(&repo), before);
    assert_eq!(object_folders_left(&isolated), Vec::<String>::new());
}

#[test]
fn a_repository_that_borrows_its_objects_is_listed_whole() {
    let isolated = Isolated::new("index-read-borrowed").unwrap();
    let source = sparse_with_a_staged_file(&isolated, "source", None);
    let repo = sparse_with_a_staged_file(&isolated, "borrowing", Some(&source));
    let before = objects_held(&repo);
    assert_eq!(tracked_paths(&git_in(&isolated), &repo), TRACKED);
    assert_eq!(objects_held(&repo), before);
}

#[cfg(unix)]
#[test]
fn a_repository_whose_path_holds_the_list_separator_is_listed_whole() {
    let isolated = Isolated::new("index-read-separator").unwrap();
    let repo = sparse_with_a_staged_file(&isolated, "one:two/repo", None);
    let before = objects_held(&repo);
    assert_eq!(tracked_paths(&git_in(&isolated), &repo), TRACKED);
    assert_eq!(objects_held(&repo), before);
}

#[test]
fn every_call_reading_an_index_is_given_a_folder_of_saw_s_own() {
    let reading: Vec<_> = ALL.iter().filter(|shape| shape.context() == Context::Untrusted && ["ls-files", "status", "check-attr"].contains(&shape.subcommand())).collect();
    assert!(!reading.is_empty());
    for shape in reading {
        assert!(shape.reads_the_index(), "`git {}` reads the operator's index", shape.subcommand());
    }
    let folders = Folders { empty_hooks: PathBuf::from("/nonexistent/hooks"), neutral: PathBuf::from("/nonexistent/neutral") };
    let request = Request::new(Some(Path::new("/nonexistent/repo")), LS_FILES_STAGE.call());
    let refused = prepare(&request, Some(Path::new("/usr/bin/git")), &folders, &BTreeMap::new());
    let Err(GitError::Refused(why)) = refused else { panic!("{refused:?}") };
    assert!(why.contains("`git ls-files` reads the index without a folder of saw's own"), "{why}");
}

#[test]
fn an_index_read_outside_a_repository_gives_git_s_own_failure() {
    let isolated = Isolated::new("index-read-no-repository").unwrap();
    let folder = folder_in(&isolated, "not-a-repository");
    let done = git_in(&isolated).run(&Request::new(Some(&folder), LS_FILES_STAGE.call())).unwrap();
    assert!(!done.succeeded());
    assert!(String::from_utf8_lossy(&done.stderr).contains("not a git repository"), "{}", String::from_utf8_lossy(&done.stderr));
}
