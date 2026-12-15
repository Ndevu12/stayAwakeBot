//! Tests for the planner's walk: the repositories it finds under a path or glob, and the folders it
//! cannot list.

mod support {
    pub mod planner_folders;
}

use std::collections::BTreeSet;
use std::path::PathBuf;

use saw_engine::planner::LocalPlanner;
use saw_platform::sandbox::Isolated;
use support::planner_folders::{file, git_directory, git_for, options, pattern, work_tree};

#[test]
fn a_sweep_finds_each_repository_once_and_none_inside_another_or_left_out() {
    let isolated = Isolated::new("planner-sweep").unwrap();
    let git = git_for(&isolated);
    let tree = isolated.folder("tree").unwrap();
    for folder in ["a", "a/inner", "plain/x/y", "node_modules/dep"] {
        work_tree(&tree.join(folder));
    }
    git_directory(&tree.join("mirror.git"));
    file(&tree.join("plain/notes.txt"));
    let planner = LocalPlanner::new(&git, None, isolated.root().join("home"), &options(&["node_modules"]));
    let found = planner.discover_local_repos(&[pattern(&tree), pattern(&tree.join("a"))]);
    let expected: BTreeSet<PathBuf> = ["a", "mirror.git", "plain/x/y"].iter().map(|folder| tree.join(folder)).collect();
    assert_eq!(found.repositories.len(), expected.len(), "{found:?}");
    assert_eq!(found.repositories.into_iter().collect::<BTreeSet<_>>(), expected);
    assert!(found.unreadable.is_empty());
}

#[test]
fn a_glob_walks_from_the_folder_before_its_first_wildcard_else_the_folder_above_it() {
    let isolated = Isolated::new("planner-glob").unwrap();
    let git = git_for(&isolated);
    let tree = isolated.folder("tree").unwrap();
    work_tree(&tree.join("apps/one"));
    work_tree(&tree.join("libs/two"));
    let planner = LocalPlanner::new(&git, None, isolated.root().join("home"), &options(&[]));
    assert_eq!(planner.discover_local_repos(&[format!("{}/apps/*", pattern(&tree))]).repositories, [tree.join("apps/one")]);
    let both: BTreeSet<PathBuf> = planner.discover_local_repos(&[format!("{}/li*", pattern(&tree))]).repositories.into_iter().collect();
    assert_eq!(both, [tree.join("apps/one"), tree.join("libs/two")].into_iter().collect());
}

#[test]
fn a_path_that_is_not_there_is_walked_from_the_folder_above_it() {
    let isolated = Isolated::new("planner-missing").unwrap();
    let git = git_for(&isolated);
    let tree = isolated.folder("tree").unwrap();
    work_tree(&tree.join("beside"));
    let planner = LocalPlanner::new(&git, None, isolated.root().join("home"), &options(&[]));
    let typo = pattern(&tree.join("typo"));
    assert_eq!(planner.discover_local_repos(std::slice::from_ref(&typo)).repositories, [tree.join("beside")]);
    assert!(planner.resolve_local_targets(&[typo]).unwrap().targets.is_empty());
    assert!(planner.discover_local_repos(&[pattern(&tree.join("typo/deeper"))]).repositories.is_empty());
}

#[test]
fn the_home_folder_is_what_a_tilde_names() {
    let isolated = Isolated::new("planner-home").unwrap();
    let git = git_for(&isolated);
    let home = isolated.folder("home").unwrap();
    work_tree(&home.join("code/r1"));
    let planner = LocalPlanner::new(&git, None, home.clone(), &options(&[]));
    assert_eq!(planner.discover_local_repos(&["~/code/*".to_string()]).repositories, [home.join("code/r1")]);
}

#[cfg(unix)]
#[test]
fn a_folder_the_walk_cannot_list_is_reported_and_left_unsearched() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    let isolated = Isolated::new("planner-locked").unwrap();
    let git = git_for(&isolated);
    let tree = isolated.folder("tree").unwrap();
    let locked = tree.join("locked");
    work_tree(&locked.join("r"));
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let listable_anyway = fs::read_dir(&locked).is_ok();
    let planner = LocalPlanner::new(&git, None, isolated.root().join("home"), &options(&[]));
    let found = planner.discover_local_repos(&[pattern(&tree)]);
    let plan = planner.resolve_local_targets(&[pattern(&tree), pattern(&locked)]).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    if listable_anyway {
        return;
    }
    assert_eq!(found.unreadable, [locked.clone()]);
    assert_eq!(plan.unsearched, [locked.clone()]);
    let planned: Vec<_> = plan.targets.iter().map(|target| (target.root.clone(), target.kind.name())).collect();
    assert_eq!(planned, [(tree, "directory"), (locked, "directory")]);
}

#[test]
fn a_sweep_past_its_deadline_stops_before_the_next_folder_it_would_visit() {
    let isolated = Isolated::new("planner-deadline").unwrap();
    let git = git_for(&isolated);
    let tree = isolated.folder("tree").unwrap();
    work_tree(&tree.join("a"));
    let passed = saw_platform::deadline::Deadline::after_seconds(0.000_001);
    std::thread::sleep(std::time::Duration::from_millis(5));
    let planner = LocalPlanner::new(&git, None, isolated.root().join("home"), &options(&[])).until(passed);
    let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| planner.discover_local_repos(&[pattern(&tree)])));
    let carried = stopped.expect_err("the sweep ran past its deadline");
    assert!(saw_platform::deadline::reached(&*carried));
    let unlimited = LocalPlanner::new(&git, None, isolated.root().join("home"), &options(&[]));
    assert_eq!(unlimited.discover_local_repos(&[pattern(&tree)]).repositories, vec![tree.join("a")]);
}
