//! Tests that a command removes the folder its run made in the temporary folder, or the next run does when a
//! signal ended it, and that every git it starts finds the hooks folder it is given.

#![cfg(unix)]

mod support;

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::scratch::disk_runs::FILE_SYSTEMS_WITH_SEEN_LOCKS;
use saw_platform::sandbox::write::hold;
use support::kept::Home;
use support::{run_in, script, took, variable};

const SAW: &str = env!("CARGO_BIN_EXE_saw");
const COMMANDS: [&[&str]; 13] = [
    &["scan", "."],
    &["fix", "."],
    &["discard", "."],
    &["guard", "check", "."],
    &["guard", "drift", "."],
    &["doctor"],
    &["hook", "install"],
    &["hook", "status"],
    &["hook", "run", "post-merge", "0"],
    &["hook", "run", "post-checkout", "0000000000000000000000000000000000000000", "HEAD", "1"],
    &["hook", "run", "post-rewrite", "rebase"],
    &["hook", "repair"],
    &["hook", "uninstall"],
];

/// A repository, an empty temporary folder, and a git that logs each hooks folder it is given and does not find.
struct Watched {
    home: Home,
    repo: PathBuf,
    temporary: PathBuf,
}

impl Watched {
    fn new(name: &str) -> Watched {
        let home = Home::new(Isolated::new(name).unwrap());
        let repo = home.repository("project");
        let (temporary, programs) = (home.dir.join("temporary"), home.dir.join("programs"));
        fs::create_dir_all(&temporary).unwrap();
        fs::create_dir_all(&programs).unwrap();
        let checked = "for given in \"$@\"; do case \"$given\" in core.hooksPath=/*) [ -d \"${given#core.hooksPath=}\" ] || echo \"missing: $*\" >> \"$LOG\";; esac; done";
        script(&programs.join("git"), &format!("#!/bin/sh\nLOG={:?}\necho ran >> \"$LOG\"\n{checked}\nexec {:?} \"$@\"\n", home.log, home.git));
        Watched { home, repo, temporary }
    }

    fn variables(&self) -> Vec<(OsString, OsString)> {
        let mut variables = self.home.variables();
        variables.push(variable("TMPDIR", &self.temporary));
        variables.push(variable("PATH", format!("{}:/usr/bin:/bin", self.home.dir.join("programs").display())));
        variables
    }
}

#[test]
fn a_command_leaves_nothing_in_the_temporary_folder() {
    let watched = Watched::new("leaves-no-folder");
    for command in COMMANDS {
        let done = run_in(Path::new(SAW), command, &watched.repo, &watched.variables());
        let left: Vec<_> = fs::read_dir(&watched.temporary).unwrap().map(|entry| entry.unwrap().file_name()).collect();
        assert!(left.is_empty(), "{command:?} left {left:?}: {}", done.said());
    }
}

#[test]
fn a_run_ended_by_a_signal_leaves_a_folder_that_the_next_run_removes() {
    let watched = Watched::new("ended-by-a-signal");
    let git = watched.home.dir.join("programs/git");
    let kept = fs::read_to_string(&git).unwrap();
    script(&git, "#!/bin/sh\nkill -TERM $PPID\nsleep 1\n");
    let left = || fs::read_dir(&watched.temporary).unwrap().map(|entry| entry.unwrap().path()).collect::<Vec<_>>();
    let ended = run_in(Path::new(SAW), &["scan", "."], &watched.repo, &watched.variables());
    assert!(!ended.success() && left().len() == 1, "{:?}: {}", left(), ended.said());
    let locks_are_seen = hold(&watched.temporary).unwrap().file_system_type().is_some_and(|kind| FILE_SYSTEMS_WITH_SEEN_LOCKS.contains(&kind));
    script(&git, &kept);
    let next = run_in(Path::new(SAW), &["scan", "."], &watched.repo, &watched.variables());
    assert_eq!(left().is_empty(), locks_are_seen, "{:?}: {}", left(), next.said());
}

#[test]
fn every_git_a_command_starts_finds_the_hooks_folder_it_is_given() {
    let watched = Watched::new("hooks-folder-stays");
    let mut runs = 0;
    for command in COMMANDS {
        run_in(Path::new(SAW), command, &watched.repo, &watched.variables());
        let log = took(&watched.home.log).unwrap_or_default();
        let missing: Vec<&str> = log.lines().filter(|line| line.starts_with("missing")).collect();
        assert!(missing.is_empty(), "{command:?} gave git a hooks folder that is gone: {missing:#?}");
        runs += log.lines().count();
    }
    assert!(runs > COMMANDS.len(), "the watched git ran {runs} times");
}
