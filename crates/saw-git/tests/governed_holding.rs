//! Tests for the holding folder: what saw puts there, what it refuses, its lock and its clearing.

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use saw_git::governed::holding::{self, BUSY, HOLDS_OTHER_FILES, NOT_A_FOLDER, OUTSIDE_EVERY_REPOSITORY, OVERLAPS_THE_FOLDER};
use saw_git::{Folders, Git};
use saw_platform::folder_lock::{self, HoldError, LOCK_NAME};
use saw_platform::sandbox::Isolated;

mod support;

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

    /// Fill a holding folder the way a replay leaves it: a repository, the working tree linked to it,
    /// no hooks, the state and the lock.
    fn filled_holding(&self, relative: &str) -> PathBuf {
        let into = self.folder(relative);
        let bare = into.join(holding::REPOSITORY);
        support::fixture_git(&self.git.inherited, &into, &["init", "--bare", "-q", holding::REPOSITORY], &[]);
        fs::create_dir(into.join(holding::WORK_TREE)).unwrap();
        fs::write(into.join(holding::WORK_TREE).join(".git"), format!("gitdir: {}\n", bare.display())).unwrap();
        fs::create_dir(into.join(holding::NO_HOOKS)).unwrap();
        fs::write(into.join(holding::STATE), b"{}").unwrap();
        fs::write(into.join(LOCK_NAME), b"").unwrap();
        into
    }
}

#[test]
fn clearing_removes_only_what_saw_put_there_and_keeps_the_lock() {
    let places = Places::new("governed-clear");
    let into = places.filled_holding("holding");
    assert_eq!(holding::clear(&places.git, &into), None);
    let left: Vec<String> = fs::read_dir(&into).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert_eq!(left, vec![LOCK_NAME.to_string()]);
    assert_eq!(holding::clear(&places.git, &places.isolated.path("never-made").unwrap()), None);
}

#[test]
fn a_holding_folder_with_files_saw_did_not_put_there_is_refused_and_left_whole() {
    let places = Places::new("governed-foreign");
    let into = places.filled_holding("holding");
    fs::write(into.join("notes.txt"), b"mine").unwrap();
    assert_eq!(holding::clear(&places.git, &into), Some(HOLDS_OTHER_FILES));
    assert_eq!(holding::holds_other_files(&places.git, &into), Some(HOLDS_OTHER_FILES));
    assert!(into.join(holding::REPOSITORY).is_dir() && into.join("notes.txt").is_file());
}

#[test]
fn a_repository_under_one_of_saws_names_that_saw_did_not_link_is_refused() {
    let places = Places::new("governed-unlinked");
    let into = places.folder("holding");
    support::fixture_git(&places.git.inherited, &into, &["init", "-q", holding::WORK_TREE], &[]);
    assert_eq!(holding::holds_other_files(&places.git, &into), Some(HOLDS_OTHER_FILES));
    assert_eq!(holding::clear(&places.git, &into), Some(HOLDS_OTHER_FILES));
    assert!(into.join(holding::WORK_TREE).join(".git").is_dir());
}

#[test]
fn a_file_in_place_of_the_holding_folder_is_refused() {
    let places = Places::new("governed-file");
    let into = places.isolated.file("holding", b"x").unwrap();
    assert_eq!(holding::clear(&places.git, &into), Some(NOT_A_FOLDER));
}

#[test]
fn a_holding_folder_inside_a_repository_or_the_open_folder_is_refused() {
    let places = Places::new("governed-places");
    let repo = places.folder("repo");
    support::fixture_git(&places.git.inherited, &repo, &["init", "-q"], &[]);
    let inside = places.folder("repo/holding");
    assert_eq!(holding::in_a_repository(&places.git, &inside), Some(OUTSIDE_EVERY_REPOSITORY));
    let apart = places.folder("apart");
    assert_eq!(holding::in_a_repository(&places.git, &apart), None);
    assert_eq!(holding::overlaps(&inside, &[repo.clone()]), Some(OVERLAPS_THE_FOLDER));
    assert_eq!(holding::overlaps(&places.isolated.root().to_path_buf(), &[repo.clone()]), Some(OVERLAPS_THE_FOLDER));
    assert_eq!(holding::overlaps(&repo, &[repo.clone()]), Some(OVERLAPS_THE_FOLDER));
    assert_eq!(holding::overlaps(&apart, &[repo.clone(), repo.join(".git")]), None);
}

#[test]
fn a_second_run_waits_for_the_first_and_is_told_the_folder_is_busy() {
    let places = Places::new("governed-lock");
    let into = places.folder("holding");
    let first = holding::hold(&into).unwrap();
    match folder_lock::hold(&into, Duration::from_millis(300)) {
        Err(HoldError::Busy) => {}
        other => panic!("a second hold was not refused: {other:?}"),
    }
    drop(first);
    assert!(folder_lock::hold(&into, Duration::from_millis(300)).is_ok());
    assert!(into.join(LOCK_NAME).is_file());
    assert_eq!(BUSY, "another saw run is using this holding folder");
}
