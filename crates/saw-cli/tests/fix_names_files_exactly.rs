//! Tests that a fix reads, takes out and names each file by the exact name git stores.

#![cfg(target_os = "linux")]

mod support;

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use saw_platform::sandbox::Isolated;
use support::kept::Home;
use support::loader_sample::{CLEAN_CONFIG, payload, suspected};
use support::run_in;

const SAW: &str = env!("CARGO_BIN_EXE_saw");
const FIX_BRANCH: &str = "security/auto-clean-main";

/// Write a file under a name of these bytes, making its folder.
fn write(repo: &Path, name: &[u8], content: &str) {
    let path = repo.join(OsStr::from_bytes(name));
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

/// Commit everything in the repository.
fn commit(home: &Home, repo: &Path, message: &str) {
    home.real(repo, &["add", "-A"]);
    home.real(repo, &["commit", "-q", "-m", message]);
}

/// Give what git answers in the repository.
fn answer(home: &Home, repo: &Path, args: &[&str]) -> Vec<u8> {
    run_in(&home.git, args, repo, &home.variables()).stdout
}

/// Give the entry a branch stores under a name: its mode, kind and object, none when it stores none.
fn entry(home: &Home, repo: &Path, branch: &str, name: &[u8]) -> Option<Vec<u8>> {
    let listed = answer(home, repo, &["ls-tree", "-r", "-z", branch]);
    listed.split(|byte| *byte == 0).find_map(|line| line.strip_suffix(name)?.strip_suffix(b"\t").map(<[u8]>::to_vec))
}

#[test]
fn a_fix_restores_a_suspected_loader_and_names_a_removed_lockfile() {
    let home = Home::new(Isolated::new("fix-exact-names").unwrap());
    let repo = home.repository("project");
    let (accented, lockfile, beside) = (&b"caf\xe9/postcss.config.mjs"[..], &b"web\\app/yarn.lock"[..], &b"web/app/yarn.lock/keep"[..]);
    write(&repo, b"postcss.config.mjs", CLEAN_CONFIG);
    write(&repo, accented, CLEAN_CONFIG);
    commit(&home, &repo, "clean");
    let clean = entry(&home, &repo, "main", accented);
    write(&repo, b"postcss.config.mjs", &payload());
    write(&repo, accented, &suspected());
    write(&repo, lockfile, "\n");
    write(&repo, beside, "a folder\n");
    commit(&home, &repo, "delivery");
    let done = run_in(Path::new(SAW), &["fix", "."], &repo, &home.variables());
    let said = String::from_utf8_lossy(&done.stdout).into_owned() + &done.said();
    assert!(clean.is_some() && entry(&home, &repo, "main", accented) != clean);
    assert_eq!(entry(&home, &repo, FIX_BRANCH, accented), clean, "{said}");
    assert!(entry(&home, &repo, "main", lockfile).is_some() && entry(&home, &repo, FIX_BRANCH, lockfile).is_none(), "{said}");
    assert!(entry(&home, &repo, FIX_BRANCH, beside).is_some(), "{said}");
    let message = String::from_utf8(answer(&home, &repo, &["log", "-1", "--format=%B", FIX_BRANCH])).unwrap();
    assert!(message.contains("remove: web\\app/yarn.lock") && !message.contains("web/app/yarn.lock"), "{message}");
}
