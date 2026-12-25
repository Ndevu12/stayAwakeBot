//! A copy of the stand-in program under git's own name is still a stand-in, and saw runs the real
//! git behind it.

#[path = "support/running.rs"]
mod running;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;

use running::{real_git, STANDIN};

const GIT_NAME: &str = if cfg!(windows) { "git.exe" } else { "git" };

/// Copy the stand-in into its own folder under git's name.
fn standin_copied_as_git(sandbox: &Isolated) -> PathBuf {
    let copy = sandbox.folder("copied").unwrap().join(GIT_NAME);
    fs::copy(STANDIN, &copy).unwrap();
    copy
}

/// The sandbox's variables with a PATH that finds the copy before the real git.
fn path_copy_first(sandbox: &Isolated, copy: &Path, git: &Path) -> BTreeMap<OsString, OsString> {
    let mut variables = sandbox.sandbox().env().os_variables().clone();
    let folders = [copy.parent().unwrap().to_path_buf(), git.parent().unwrap().to_path_buf()];
    variables.insert("PATH".into(), std::env::join_paths(folders).unwrap());
    variables
}

#[test]
fn a_copy_of_the_standin_named_git_is_known_for_a_standin() {
    let sandbox = Isolated::new("standin-copied-as-git").unwrap();
    let copy = standin_copied_as_git(&sandbox);
    assert!(saw_git::is_standin(&copy), "{}", copy.display());
    assert!(!saw_git::is_standin(&real_git(&sandbox)));
}

#[test]
fn saw_runs_the_real_git_behind_a_copy_of_the_standin() {
    let sandbox = Isolated::new("standin-copied-ahead-of-git").unwrap();
    let copy = standin_copied_as_git(&sandbox);
    let git = real_git(&sandbox);
    let found = saw_git::real_git(&path_copy_first(&sandbox, &copy, &git)).expect("the real git behind the copy");
    assert_ne!(found, copy);
    assert_eq!(found.parent(), git.parent());
}

#[cfg(windows)]
#[test]
fn a_git_in_a_quoted_folder_on_path_is_found() {
    let sandbox = Isolated::new("standin-quoted-folder").unwrap();
    let (git, mut variables) = (real_git(&sandbox), sandbox.sandbox().env().os_variables().clone());
    variables.insert("PATH".into(), format!("\"{}\"", git.parent().unwrap().display()).into());
    assert_eq!(saw_git::real_git(&variables), Some(git));
}
