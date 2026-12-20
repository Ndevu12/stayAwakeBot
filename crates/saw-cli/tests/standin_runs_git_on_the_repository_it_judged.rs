#![cfg(unix)]
//! The real git runs on the repository the stand-in judged, never one a link names by the time git
//! starts, and a pinned command does what git does on its own.

mod support;

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use saw_platform::sandbox::Isolated;
use support::kept::Home;
use support::run_in;

const RUNS: usize = 300;
const READS: [&[&str]; 6] = [
    &["rev-parse", "--git-dir", "--git-common-dir", "--show-toplevel"],
    &["rev-parse", "--git-dir", "--git-common-dir", "--show-prefix", "--is-inside-work-tree", "--is-bare-repository", "--is-inside-git-dir"],
    &["status", "--porcelain=v1", "--branch"],
    &["log", "--oneline"],
    &["ls-files"],
    &["rev-parse", "--absolute-git-dir"],
];

/// Require the same exit code and output from git through the stand-in and the real git in a folder.
fn same_as_git(home: &Home, folder: &Path, args: &[&str]) {
    let real = run_in(&home.git, args, folder, &home.variables());
    let through = home.standin(folder, args);
    let shown = |out: &support::Output| String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!((through.code, shown(&through)), (real.code, shown(&real)), "git {args:?} in {}: {}", folder.display(), through.said());
}

/// Require that every read does what git does in a folder.
fn reads_as_git(home: &Home, folder: &Path) {
    for args in READS {
        same_as_git(home, folder, args);
    }
}

#[test]
fn a_link_flipped_while_the_standin_judges_never_runs_the_other_repositorys_program() {
    let home = Home::new(Isolated::new("standin-pin-flip").unwrap());
    for side in ["kept", "other"] {
        let repo = home.repository(&format!("{side}/repo"));
        let monitor = home.dir.join(side).join("monitor");
        home.program(&monitor, side);
        home.real(&repo, &["config", "core.fsmonitor", &monitor.display().to_string()]);
    }
    home.keep(&home.dir.join("kept/repo"));
    let link = home.dir.join("link");
    symlink(home.dir.join("kept"), &link).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let flipping = {
        let (stop, link, sides) = (stop.clone(), link.clone(), [home.dir.join("other"), home.dir.join("kept")]);
        thread::spawn(move || {
            let next = link.with_extension("next");
            for side in sides.iter().cycle() {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let _ = fs::remove_file(&next);
                symlink(side, &next).unwrap();
                fs::rename(&next, &link).unwrap();
            }
        })
    };
    let (mut other, mut kept) = (0, 0);
    for _ in 0..RUNS {
        home.standin(&home.dir, &["-C", "link/repo", "status", "--porcelain"]);
        let ran = home.ran();
        other += usize::from(ran.contains("other"));
        kept += usize::from(ran.contains("kept"));
    }
    stop.store(true, Ordering::Relaxed);
    flipping.join().unwrap();
    assert_eq!(other, 0, "the other repository's program ran in {other} of {RUNS} runs");
    assert!(kept > 0, "no run reached the kept repository");
}

#[test]
fn a_working_tree_its_subfolder_its_git_folder_and_a_named_folder_read_as_git_does() {
    let home = Home::new(Isolated::new("standin-pin-tree").unwrap());
    let repo = home.repository("repo");
    fs::create_dir_all(repo.join("sub")).unwrap();
    fs::write(repo.join("sub/b"), "b\n").unwrap();
    home.real(&repo, &["add", "sub/b"]);
    home.real(&repo, &["commit", "-q", "-m", "second"]);
    fs::write(repo.join("sub/c"), "c\n").unwrap();
    for folder in [repo.clone(), repo.join("sub"), repo.join(".git"), repo.join(".git/refs")] {
        reads_as_git(&home, &folder);
    }
    for args in READS {
        same_as_git(&home, &home.dir, &[&["-C", "repo/sub"], args].concat());
    }
}

#[test]
fn a_bare_repository_and_a_linked_worktree_read_as_git_does() {
    let home = Home::new(Isolated::new("standin-pin-shapes").unwrap());
    let repo = home.repository("repo");
    home.real(&home.dir, &["clone", "-q", "--bare", "repo", "bare.git"]);
    home.real(&repo, &["worktree", "add", "-q", "../linked"]);
    fs::write(home.dir.join("linked/new"), "new\n").unwrap();
    for folder in [home.dir.join("bare.git"), home.dir.join("bare.git/refs"), home.dir.join("linked")] {
        reads_as_git(&home, &folder);
    }
}

#[test]
fn init_and_clone_make_the_repository_they_name_as_git_does() {
    let home = Home::new(Isolated::new("standin-pin-init").unwrap());
    let repo = home.repository("repo");
    let outside = home.dir.join("outside");
    fs::create_dir_all(&outside).unwrap();
    for (folder, made) in [(outside.clone(), outside.join("fresh")), (repo.clone(), repo.join("inner"))] {
        let done = home.standin(&folder, &["init", "-q", made.file_name().unwrap().to_str().unwrap()]);
        assert!(done.success() && made.join(".git/HEAD").is_file(), "{}: {}", made.display(), done.said());
    }
    let done = home.standin(&outside, &["clone", "-q", "../repo", "copy"]);
    assert!(done.success(), "{}", done.said());
    same_as_git(&home, &outside.join("copy"), &["log", "--oneline"]);
}
