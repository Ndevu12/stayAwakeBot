//! Tests that every git call writing an index on the operator's repository runs only on a private
//! index named by `GIT_INDEX_FILE`, and is refused without one.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use saw_git::calls::{ALL, UPDATE_INDEX_ENTRIES};
use saw_git::{Context, Folders, GitError, Request, prepare};

const WRITES_AN_INDEX: [&str; 3] = ["read-tree", "write-tree", "update-index"];

fn folders() -> Folders {
    Folders { empty_hooks: PathBuf::from("/nonexistent/hooks"), neutral: PathBuf::from("/nonexistent/neutral") }
}

#[test]
fn each_call_writing_the_operators_index_needs_a_private_one() {
    let writing: Vec<_> = ALL.iter().filter(|shape| shape.context() == Context::Untrusted && WRITES_AN_INDEX.contains(&shape.subcommand())).collect();
    assert!(!writing.is_empty());
    for shape in writing {
        assert!(shape.needs_a_private_index(), "`git {}` writes the operator's index", shape.subcommand());
    }
}

#[test]
fn a_call_without_a_private_index_is_refused_in_main_s_words() {
    let repo = Some(Path::new("/nonexistent/repo"));
    let mut request = Request::new(repo, UPDATE_INDEX_ENTRIES.call());
    let refused = prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new());
    let Err(GitError::Refused(why)) = refused else { panic!("{refused:?}") };
    assert!(why.contains("`git update-index` outside a private GIT_INDEX_FILE touches the operator's index"), "{why}");
    let named = BTreeMap::from([(OsString::from("GIT_INDEX_FILE"), OsString::from("/nonexistent/index"))]);
    request.env = Some(&named);
    assert!(prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new()).is_ok());
}
