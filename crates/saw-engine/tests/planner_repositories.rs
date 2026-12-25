//! Tests for which folders are repositories to the planner, the repository a folder lies in, and
//! what a run that names nothing acts on.

mod support {
    pub mod planner_folders;
}

use std::fs;
use std::path::Path;

use saw_engine::planner::{LocalPlanner, bare_run_targets, no_repository_in};
use saw_git::Git;
use saw_platform::sandbox::Isolated;
use support::planner_folders::{file, git_directory, git_for, options, pattern, work_tree};

#[test]
fn a_bare_git_directory_is_a_repository_and_a_lone_head_is_not() {
    let isolated = Isolated::new("planner-bare").unwrap();
    let git = git_for(&isolated);
    let bare = isolated.folder("mirror.git").unwrap();
    git_directory(&bare);
    let partial = isolated.folder("partial").unwrap();
    fs::write(partial.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    file(&partial.join("README.md"));
    let planner = LocalPlanner::new(&git, None, isolated.root().join("home"), &options(&[]));
    assert!(planner.is_a_repository(&bare));
    assert!(!planner.is_a_repository(&partial));
}

#[cfg(unix)]
#[test]
fn a_head_that_links_to_the_refs_folder_itself_is_no_git_directory() {
    let isolated = Isolated::new("planner-head-link").unwrap();
    let silent = Git { program: None, ..git_for(&isolated) };
    let folder = isolated.folder("head-link").unwrap();
    git_directory(&folder);
    fs::remove_file(folder.join("HEAD")).unwrap();
    std::os::unix::fs::symlink("refs", folder.join("HEAD")).unwrap();
    let planner = LocalPlanner::new(&silent, None, isolated.root().join("home"), &options(&[]));
    assert!(!planner.is_a_repository(&folder));
    fs::remove_file(folder.join("HEAD")).unwrap();
    std::os::unix::fs::symlink("refs/heads/main", folder.join("HEAD")).unwrap();
    assert!(planner.is_a_repository(&folder));
}

#[test]
fn a_git_link_that_leads_nowhere_is_a_plain_folder_and_one_that_leads_somewhere_is_a_repository() {
    let isolated = Isolated::new("planner-git-link").unwrap();
    let git = git_for(&isolated);
    let nowhere = isolated.folder("pkg/sdk-core").unwrap();
    fs::write(nowhere.join(".git"), "gitdir: ../../.git/modules/sdk-core\n").unwrap();
    let real = isolated.folder("real.git").unwrap();
    git_directory(&real);
    let linked = isolated.folder("linked").unwrap();
    fs::write(linked.join(".git"), format!("gitdir: {}\n", real.display())).unwrap();
    let planner = LocalPlanner::new(&git, None, isolated.root().join("home"), &options(&[]));
    assert!(!planner.is_a_repository(&nowhere));
    assert!(planner.is_a_repository(&linked));
    let targets = planner.resolve_local_targets(&[pattern(&isolated.root().join("pkg"))]).unwrap().targets;
    assert_eq!(targets.iter().map(|target| (target.root.clone(), target.kind.name())).collect::<Vec<_>>(), [(nowhere, "directory")]);
}

#[test]
fn a_git_directory_git_gives_no_answer_about_counts_as_a_repository() {
    let isolated = Isolated::new("planner-no-answer").unwrap();
    let answering = git_for(&isolated);
    let silent = Git { program: None, ..answering.clone() };
    let work = isolated.folder("work").unwrap();
    git_directory(&work.join(".git"));
    fs::write(work.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
    let home = isolated.root().join("home");
    let inside = work.join(".git");
    assert!(!LocalPlanner::new(&answering, None, home.clone(), &options(&[])).is_a_repository(&inside));
    assert!(LocalPlanner::new(&silent, None, home, &options(&[])).is_a_repository(&inside));
}

#[test]
fn a_linked_worktree_git_directory_git_gives_no_answer_about_reads_its_commondir_as_main_does() {
    let isolated = Isolated::new("planner-commondir").unwrap();
    let silent = Git { program: None, ..git_for(&isolated) };
    let common = isolated.folder("main.git").unwrap();
    git_directory(&common);
    let linked = isolated.folder("main.git/worktrees/w").unwrap();
    fs::write(linked.join("HEAD"), "ref: refs/heads/w\n").unwrap();
    let planner = LocalPlanner::new(&silent, None, isolated.root().join("home"), &options(&[]));
    for commondir in [&b"../..\n"[..], b"../..\r\n", b"../..\n\n", b"../.. \n"] {
        fs::write(linked.join("commondir"), commondir).unwrap();
        assert!(planner.is_a_repository(&linked), "{:?}", String::from_utf8_lossy(commondir));
    }
    for commondir in [&b"../..\0x\n"[..], b"../..\r\n\0", b""] {
        fs::write(linked.join("commondir"), commondir).unwrap();
        assert!(!planner.is_a_repository(&linked), "{:?}", String::from_utf8_lossy(commondir));
    }
}

#[test]
fn the_repository_a_folder_lies_in_is_found_from_inside_it() {
    let isolated = Isolated::new("planner-enclosing").unwrap();
    let git = git_for(&isolated);
    let repository = isolated.folder("repo").unwrap();
    work_tree(&repository);
    let deep = isolated.folder("repo/src/deep").unwrap();
    let plain = isolated.folder("plain/x").unwrap();
    let planner = LocalPlanner::new(&git, None, isolated.root().join("home"), &options(&[]));
    assert_eq!(planner.enclosing_repo_root(&deep), repository);
    assert_eq!(planner.enclosing_repo_root(&plain.join("..").join("x")), plain);
}

#[test]
fn a_run_that_names_nothing_acts_on_the_home_folder() {
    let home = Path::new("/home/someone/");
    assert_eq!(bare_run_targets(&[], home), ["/home/someone".into()]);
    assert_eq!(bare_run_targets(&["~/code/*".to_string()], home), ["~/code/*".into()]);
}

#[test]
fn the_line_for_no_repository_names_each_place_from_the_home_folder() {
    let home = Path::new("/home/someone");
    let places = ["/home/someone/code".into(), "/elsewhere".into()];
    assert_eq!(
        no_repository_in(&places, home, "scanned", "saw scan"),
        "No git repository in ~/code, /elsewhere, so nothing was scanned. Run it inside a repository, or name one: `saw scan <folder>`."
    );
    assert!(no_repository_in(&[], home, "scanned", "saw scan").starts_with("No git repository in the current folder,"));
}
