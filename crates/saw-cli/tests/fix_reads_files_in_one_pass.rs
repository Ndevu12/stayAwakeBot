//! Tests that a fix starts as many git processes for many files as for few, and commits only what it changed.

#![cfg(unix)]

mod support;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::kept::Home;
use support::loader_sample::{CLEAN_CONFIG, payload_set_apart};
use support::{run_in, script};

const SAW: &str = env!("CARGO_BIN_EXE_saw");
const FIX_BRANCH: &str = "security/auto-clean-main";

/// A repository with an infected build configuration beside `count` source files, some of them alike.
fn infected(home: &Home, count: usize) -> PathBuf {
    let repo = home.repository("project");
    fs::create_dir_all(repo.join("src")).unwrap();
    for number in 0..count {
        fs::write(repo.join(format!("src/{number}.txt")), format!("{}\n", number / 2)).unwrap();
    }
    fs::write(repo.join("empty"), "").unwrap();
    fs::write(repo.join("run.sh"), "#!/bin/sh\n").unwrap();
    fs::set_permissions(repo.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    symlink("src/0.txt", repo.join("linked")).unwrap();
    for content in [CLEAN_CONFIG, &payload_set_apart()] {
        fs::write(repo.join("postcss.config.mjs"), content).unwrap();
        home.real(&repo, &["add", "-A"]);
        home.real(&repo, &["commit", "-q", "-m", "change"]);
    }
    repo
}

/// Run a fix of a repository of `count` source files, and give how many times it ran git.
fn git_runs(count: usize) -> usize {
    let home = Home::new(Isolated::new(&format!("fix-one-pass-{count}")).unwrap());
    let repo = infected(&home, count);
    let (on_path, runs) = (home.dir.join("only-git/git"), home.dir.join("git-runs"));
    fs::remove_file(&on_path).unwrap();
    script(&on_path, &format!("#!/bin/sh\necho run >> '{}'\nexec '{}' \"$@\"\n", runs.display(), home.git.display()));
    let done = run_in(Path::new(SAW), &["fix", "."], &repo, &home.variables());
    let changed = run_in(&home.git, &["diff", "--name-status", "main", FIX_BRANCH], &repo, &home.variables());
    assert_eq!(String::from_utf8_lossy(&changed.stdout), "M\tpostcss.config.mjs\n", "{}{}", String::from_utf8_lossy(&done.stdout), done.said());
    fs::read_to_string(runs).unwrap().lines().count()
}

#[test]
fn a_fix_runs_git_as_often_for_many_files_as_for_few() {
    assert_eq!(git_runs(80), git_runs(4));
}
