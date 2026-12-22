//! Tests for the targets the planner names: a file, a directory or a link named by itself, the scope
//! each answers about, and each target once.

mod support {
    pub mod planner_folders;
}

use std::path::PathBuf;

use saw_engine::planner::{LocalPlanner, TargetKind};
use saw_platform::sandbox::Isolated;
use support::planner_folders::{file, git_directory, git_for, options, pattern, work_tree};

#[test]
fn a_named_file_is_rooted_at_the_repository_holding_it() {
    let isolated = Isolated::new("planner-file").unwrap();
    let git = git_for(&isolated);
    let repository = isolated.folder("repo").unwrap();
    work_tree(&repository);
    let named = file(&repository.join("src/deep/x.js")).to_path_buf();
    let planner = LocalPlanner::new(&git, None, isolated.root().join("home"), &options(&[]));
    let targets = planner.resolve_local_targets(&[pattern(&named)]).unwrap().targets;
    assert_eq!(targets.len(), 1);
    let target = &targets[0];
    assert_eq!((target.root.clone(), target.kind), (repository, TargetKind::OneFile));
    assert_eq!(target.include_only, Some(vec![PathBuf::from("src/deep/x.js")]));
    assert_eq!(target.label(), named);
    assert!(target.paths_are_project_relative() && target.where_paths_are_from().is_none());
    assert!(target.unlooked_at().unwrap().starts_with("Only the file you named was read, so these did not run: what its history"));
}

#[test]
fn a_named_folder_of_a_repository_is_read_from_the_repository_root() {
    let isolated = Isolated::new("planner-folder").unwrap();
    let git = git_for(&isolated);
    let repository = isolated.folder("repo").unwrap();
    work_tree(&repository);
    file(&repository.join("src/deep/x.js"));
    let plain = isolated.folder("plain").unwrap();
    let bare = isolated.folder("mirror.git").unwrap();
    git_directory(&bare);
    let planner = LocalPlanner::new(&git, None, isolated.root().join("home"), &options(&[]));
    let named = [pattern(&repository.join("src")), pattern(&plain), pattern(&bare.join("refs"))];
    let targets = planner.resolve_local_targets(&named).unwrap().targets;
    assert_eq!(targets[0].root, repository);
    assert_eq!(targets[0].within, Some(PathBuf::from("src")));
    assert_eq!(targets[0].scan_root(), repository.join("src"));
    assert!(targets[0].unlooked_at().unwrap().ends_with("Scan the repository it sits in for those."));
    assert_eq!((targets[1].root.clone(), targets[1].kind), (plain, TargetKind::Directory));
    assert!(targets[1].where_paths_are_from().unwrap().starts_with("Nothing here is under git"));
    assert_eq!((targets[2].root.clone(), targets[2].within.clone()), (bare, Some(PathBuf::from("refs"))));
}

#[cfg(unix)]
#[test]
fn a_link_into_a_sensitive_place_is_planned_without_reading_through_it() {
    let isolated = Isolated::new("planner-sensitive").unwrap();
    let git = git_for(&isolated);
    let home = isolated.folder("home").unwrap();
    file(&home.join(".ssh/id_test"));
    let folder = isolated.folder("plain").unwrap();
    std::os::unix::fs::symlink(home.join(".ssh/id_test"), folder.join("keys")).unwrap();
    std::os::unix::fs::symlink(home.join(".ssh"), folder.join("ssh")).unwrap();
    let planner = LocalPlanner::new(&git, None, home, &options(&[]));
    let targets = planner.resolve_local_targets(&[pattern(&folder.join("keys")), pattern(&folder.join("ssh"))]).unwrap().targets;
    let planned: Vec<_> = targets.iter().map(|target| (target.include_only.clone(), target.unread_destination)).collect();
    let unread = Some("SSH keys/config (~/.ssh)");
    assert_eq!(planned, [(Some(vec![PathBuf::from("keys")]), unread), (Some(vec![PathBuf::from("ssh")]), unread)]);
    assert_eq!(
        targets[0].destination_note().unwrap(),
        "This is a link into SSH keys/config (~/.ssh), which was not read through. Name that path directly to scan what is behind it."
    );
}

#[test]
fn a_target_named_twice_is_planned_once() {
    let isolated = Isolated::new("planner-twice").unwrap();
    let git = git_for(&isolated);
    let tree = isolated.folder("tree").unwrap();
    work_tree(&tree.join("a"));
    let named = file(&tree.join("a/x.js")).to_path_buf();
    let planner = LocalPlanner::new(&git, None, isolated.root().join("home"), &options(&[]));
    let patterns = [pattern(&tree.join("a")), format!("{}/", pattern(&tree.join("a"))), pattern(&named), pattern(&named), pattern(&tree)];
    let targets = planner.resolve_local_targets(&patterns).unwrap().targets;
    let planned: Vec<_> = targets.iter().map(|target| (target.root.clone(), target.include_only.clone())).collect();
    assert_eq!(planned, [(tree.join("a"), None), (tree.join("a"), Some(vec![PathBuf::from("x.js")]))]);
}

#[test]
fn a_file_whose_name_holds_a_wildcard_is_planned_as_that_file() {
    let isolated = Isolated::new("planner-star").unwrap();
    let git = git_for(&isolated);
    let tree = isolated.folder("tree").unwrap();
    work_tree(&tree.join("beside"));
    let named = file(&tree.join("star*name.js")).to_path_buf();
    let planner = LocalPlanner::new(&git, None, isolated.root().join("home"), &options(&[]));
    let targets = planner.resolve_local_targets(&[pattern(&named)]).unwrap().targets;
    assert_eq!(targets.iter().map(|target| target.label()).collect::<Vec<_>>(), [named]);
}

#[test]
fn a_folder_planned_by_its_path_is_rooted_there() {
    let isolated = Isolated::new("planner-itself").unwrap();
    let git = git_for(&isolated);
    let around = isolated.folder("around").unwrap();
    work_tree(&around);
    let copies = around.join("tmp/copies*");
    std::fs::create_dir_all(&copies).unwrap();
    let planner = LocalPlanner::new(&git, None, isolated.root().join("home"), &options(&[]));
    let copied = planner.folder_itself(&copies);
    assert_eq!((copied.root, copied.kind, copied.within), (copies, TargetKind::Directory, None));
    let whole = planner.folder_itself(&around);
    assert_eq!((whole.root, whole.kind, whole.within), (around, TargetKind::Repository, None));
}
