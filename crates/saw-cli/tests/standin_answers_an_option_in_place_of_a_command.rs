#![cfg(unix)]
//! Under saw's stand-in, git answers its own options in place of a command like git alone, with no word of saw.

mod support;

use std::fs;
use std::path::PathBuf;

use saw_platform::sandbox::Isolated;
use support::kept::Home;
use support::{run_in, variable};

const TOLD_AT_ONCE: [&[&str]; 13] = [
    &["--version"], &["-v"], &["version"], &["--version", "--build-options"], &["-C", ".", "--version"], &["--no-pager", "--version"], &["--version", "pull"],
    &["--exec-path"], &["-p", "--html-path"], &["--man-path"], &["--info-path"], &["--list-cmds=builtins"], &[],
];
const HOW_TO_USE_GIT: [&[&str]; 3] = [&["--help"], &["-h"], &["--no-pager", "--help"]];

/// Make a folder that is no repository, and a repository whose settings name a pager and a hook.
fn folders(home: &Home) -> [PathBuf; 2] {
    let (plain, repo) = (home.dir.join("plain"), home.repository("repo"));
    fs::create_dir_all(&plain).unwrap();
    home.filter(&home.dir.join("pager"), "pager");
    home.program(&repo.join(".git/hooks/post-checkout"), "hook");
    home.real(&repo, &["config", "core.pager", home.dir.join("pager").to_str().unwrap()]);
    [plain, repo]
}

#[test]
fn git_tells_its_version_and_folders_with_no_word_of_saw() {
    let home = Home::new(Isolated::new("option-told-at-once").unwrap());
    for folder in folders(&home) {
        for args in TOLD_AT_ONCE {
            for more in [vec![], vec![variable("GIT_WORK_TREE", &folder)]] {
                let git = run_in(&home.git, args, &folder, &[home.variables(), more.clone()].concat());
                let through_saw = home.standin_with(&folder, args, &more);
                assert_eq!((through_saw.code, &through_saw.stdout, &through_saw.stderr), (git.code, &git.stdout, &git.stderr), "git {args:?} in {folder:?} with {more:?}");
            }
        }
    }
    assert_eq!(home.ran(), "");
}

#[test]
fn git_says_how_to_use_it() {
    let home = Home::new(Isolated::new("option-help").unwrap());
    for folder in folders(&home) {
        for args in HOW_TO_USE_GIT {
            let git = run_in(&home.git, args, &folder, &home.variables());
            let through_saw = home.standin(&folder, args);
            assert_eq!((through_saw.code, &through_saw.stdout), (git.code, &git.stdout), "git {args:?} in {folder:?}: {}", through_saw.said());
        }
    }
    assert_eq!(home.ran(), "");
}

#[test]
fn an_empty_word_is_no_line_without_a_command() {
    let home = Home::new(Isolated::new("option-empty-word").unwrap());
    let [_, repo] = folders(&home);
    for args in [&["", "pull"][..], &["", "--version"], &["--no-pager", "", "pull"]] {
        let said = home.standin(&repo, args);
        assert!(said.code != Some(0) && said.said().contains("saw"), "git {args:?}: {}", said.said());
    }
    assert_eq!(home.ran(), "");
}
