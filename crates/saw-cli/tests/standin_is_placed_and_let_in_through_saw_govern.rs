#![cfg(unix)]
//! `saw govern install`, `status` and `uninstall` run the stand-in beside saw, told where this saw
//! is, and `saw govern let-in` says when no update is held.

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::{real_git, run_in, sandbox_variables, variable, Output};

const SAW: &str = env!("CARGO_BIN_EXE_saw");

fn saw_govern(sandbox: &Isolated, args: &[&str]) -> Output {
    let git_folder = sandbox.folder("git").unwrap();
    if fs::symlink_metadata(git_folder.join("git")).is_err() {
        std::os::unix::fs::symlink(real_git(sandbox), git_folder.join("git")).unwrap();
    }
    let mut variables = sandbox_variables(sandbox);
    variables.push(variable("PATH", git_folder));
    let home = sandbox.root().join("home");
    let mut given = vec!["govern"];
    given.extend(args);
    run_in(Path::new(SAW), &given, &home, &variables)
}

#[test]
fn saw_govern_places_the_standin_and_takes_it_back() {
    let sandbox = Isolated::new("saw-govern-placement").unwrap();
    let home = sandbox.root().join("home");
    let installed = saw_govern(&sandbox, &["install"]);
    assert!(installed.success(), "{}", installed.said());
    let shim: PathBuf = home.join(".config/saw/govern/bin/git");
    let standin = Path::new(SAW).with_file_name("saw-git-standin");
    assert_eq!(fs::read_link(&shim).unwrap(), standin);
    let activate = fs::read_to_string(home.join(".config/saw/govern/activate.sh")).unwrap();
    assert!(activate.contains(&format!("SAW_BIN='{SAW}'")), "{activate}");
    let status = saw_govern(&sandbox, &["status"]);
    assert!(String::from_utf8_lossy(&status.stdout).contains("saw govern: checking updates to git in terminals."), "{}", status.said());
    assert!(saw_govern(&sandbox, &["uninstall"]).success());
    assert!(fs::symlink_metadata(&shim).is_err());
    assert!(!fs::read_to_string(home.join(".profile")).unwrap().contains("saw govern"));
}

#[test]
fn saw_govern_let_in_says_when_nothing_is_held() {
    let sandbox = Isolated::new("saw-govern-let-in").unwrap();
    let out = saw_govern(&sandbox, &["let-in"]);
    assert_eq!(out.code, Some(4), "{}", out.said());
    assert!(out.said().contains("saw: no update is held for review in "), "{}", out.said());
}
