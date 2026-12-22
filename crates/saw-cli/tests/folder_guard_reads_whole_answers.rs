#![cfg(unix)]
//! A git folder whose name holds a line break is never read as two shorter names: a program its
//! settings name does not start.

mod support;

use std::fs;

use saw_platform::sandbox::Isolated;
use support::kept::Home;

#[test]
fn a_program_a_git_folder_with_a_line_break_in_its_name_sets_does_not_start() {
    let home = Home::new(Isolated::new("guard-line-break").unwrap());
    let repo = home.repository("repo");
    let program = home.dir.join("fsmonitor.sh");
    home.program(&program, "fsmonitor-of-the-git-folder");
    home.real(&repo, &["config", "core.fsmonitor", &program.display().to_string()]);
    home.real(&repo, &["config", "core.untrackedCache", "false"]);
    fs::rename(repo.join(".git"), repo.join("g\nx")).unwrap();
    fs::write(repo.join(".git"), "gitdir: g\nx\n").unwrap();
    home.real(&repo, &["init", "-q", "--bare", "x"]);
    fs::create_dir(repo.join("g")).unwrap();
    fs::write(repo.join("g/commondir"), "../x\n").unwrap();
    fs::write(repo.join("new"), "y\n").unwrap();
    home.standin(&repo, &["status", "--short"]);
    assert_eq!(home.ran(), "", "git status started the program the git folder's settings name");
}
