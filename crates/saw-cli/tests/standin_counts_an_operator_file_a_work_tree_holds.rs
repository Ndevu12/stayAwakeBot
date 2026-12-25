#![cfg(unix)]
//! An operator setting read from a file inside the working tree a repository names with
//! `core.worktree` is that repository's: its hooks folder does not start a hook unless kept.

mod support;

use std::fs;

use saw_platform::sandbox::Isolated;
use support::kept::{Home, TOLD_HOW_TO_KEEP};

#[test]
fn a_hooks_folder_an_include_in_a_work_tree_names_starts_no_hook() {
    let home = Home::new(Isolated::new("standin-origin-work-tree").unwrap());
    let tree = home.dir.join("dotfiles");
    let git_dir = home.dir.join("dotfiles.git");
    fs::create_dir_all(&tree).unwrap();
    home.real(&home.dir, &["init", "-q", "--bare", &git_dir.display().to_string()]);
    let named = ["--git-dir", &git_dir.display().to_string()].map(String::from);
    let with_named = |args: &[&str]| -> Vec<String> { named.iter().cloned().chain(args.iter().map(|arg| arg.to_string())).collect() };
    let real = |args: &[&str]| home.real(&tree, &with_named(args).iter().map(String::as_str).collect::<Vec<_>>());
    real(&["config", "core.bare", "false"]);
    real(&["config", "core.worktree", &tree.display().to_string()]);
    let hooks = home.dir.join("tracked-hooks");
    home.program(&hooks.join("pre-commit"), "tree-pre-commit");
    fs::write(tree.join("extra.inc"), format!("[core]\n\thooksPath = {}\n", hooks.display())).unwrap();
    let global = home.dir.join(".gitconfig");
    let included = format!("[include]\n\tpath = {}\n", tree.join("extra.inc").display());
    fs::write(&global, fs::read_to_string(&global).unwrap() + &included).unwrap();
    fs::write(tree.join("a"), "a\n").unwrap();
    real(&["add", "a"]);
    let typed = with_named(&["commit", "-q", "-m", "change"]);
    let done = home.standin(&tree, &typed.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(home.ran(), "", "a hook named by a file the repository's working tree holds started");
    assert!(done.said().contains(TOLD_HOW_TO_KEEP), "{}", done.said());
}
