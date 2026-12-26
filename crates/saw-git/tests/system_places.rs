//! The places saw's git uses hold no hook and lie in no repository.

use std::fs;

use saw_git::git_dir_pointers::may_be_a_git_directory;
use saw_git::system_places::{no_hooks_place, outside_every_repository};

#[test]
fn git_looks_for_hooks_below_a_file_where_none_can_lie() {
    let place = no_hooks_place();
    assert!(place.is_absolute(), "{}", place.display());
    assert!(fs::metadata(&place).is_ok_and(|found| !found.is_dir()), "{} is no file", place.display());
    assert!(fs::metadata(place.join("post-merge")).is_err());
}

#[test]
fn git_runs_outside_every_repository_in_a_folder_of_the_system() {
    let folder = outside_every_repository();
    assert!(folder.is_absolute() && folder.is_dir(), "{}", folder.display());
    assert!(!may_be_a_git_directory(&folder) && !folder.join(".git").exists());
}
