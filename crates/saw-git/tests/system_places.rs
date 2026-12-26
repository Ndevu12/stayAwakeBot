//! The places saw's git uses hold no hook, take none, and lie in no repository.

use std::fs;

use saw_git::git_dir_pointers::may_be_a_git_directory;
use saw_git::system_places::{no_hooks_place, outside_every_repository};

#[test]
fn no_hook_can_be_put_where_git_looks_for_hooks() {
    let place = no_hooks_place();
    assert!(place.is_absolute(), "{}", place.display());
    assert!(fs::metadata(&place).is_ok_and(|found| !found.is_dir()), "{} is no file", place.display());
    assert!(fs::create_dir_all(place.join("nested")).is_err());
    assert!(fs::write(place.join("post-merge"), "").is_err());
    assert!(fs::metadata(place.join("post-merge")).is_err());
}

#[test]
fn git_runs_outside_every_repository_in_a_folder_of_the_system() {
    let folder = outside_every_repository();
    assert!(folder.is_absolute() && folder.is_dir(), "{}", folder.display());
    assert!(!may_be_a_git_directory(&folder) && !folder.join(".git").exists());
}
