#![cfg(target_os = "linux")]
//! A settings file named by a path that leads each process to its own folder starts no program
//! through the stand-in, whatever saw finds at that path itself.

mod support;

use std::fs;

use saw_platform::sandbox::Isolated;
use support::kept::Home;

fn includes_through_the_folder_git_runs_in(name: &str, decoy: bool) {
    let home = Home::new(Isolated::new(name).unwrap());
    let repo = home.repository("repo");
    let program = home.dir.join("fsmonitor.sh");
    home.program(&program, "included-fsmonitor");
    fs::write(repo.join("included"), format!("[core]\n\tfsmonitor = {}\n\tuntrackedCache = false\n", program.display())).unwrap();
    home.real(&repo, &["config", "include.path", "/proc/self/cwd/included"]);
    let sub = repo.join("sub");
    fs::create_dir(&sub).unwrap();
    if decoy {
        fs::write(sub.join("included"), "[core]\n\tautocrlf = false\n").unwrap();
    }
    fs::write(sub.join("new"), "y\n").unwrap();
    home.standin(&sub, &["status", "--short"]);
    assert_eq!(home.ran(), "", "the program a file git includes names started");
}

#[test]
fn an_include_through_proc_self_cwd_starts_nothing_from_a_subfolder() {
    includes_through_the_folder_git_runs_in("standin-include-proc-cwd", false);
}

#[test]
fn an_include_through_proc_self_cwd_starts_nothing_beside_a_decoy_saw_would_read() {
    includes_through_the_folder_git_runs_in("standin-include-proc-cwd-decoy", true);
}
