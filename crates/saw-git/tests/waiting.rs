//! Tests for telling whether git would wait on a repository's configuration, reaching the git
//! directory through `.git` and `commondir` pointer files read as `git_dir_pointers` reads them.

#![cfg(unix)]

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use saw_git::waiting::config_waits;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

fn git_of(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

/// Make a git directory at `relative` whose configuration is a pipe git would wait on.
fn waiting_git_dir(isolated: &Isolated, relative: &str) -> PathBuf {
    let git_dir = isolated.folder(relative).unwrap();
    for folder in ["objects", "refs"] {
        fs::create_dir_all(git_dir.join(folder)).unwrap();
    }
    fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    isolated.pipe(&format!("{relative}/config")).unwrap();
    git_dir
}

/// Make a working tree whose `.git` file holds `pointer`, and tell whether the probe says git waits.
fn waits_through(isolated: &Isolated, pointer: &[u8]) -> bool {
    let tree = isolated.folder("tree").unwrap();
    fs::write(tree.join(".git"), pointer).unwrap();
    config_waits(&git_of(isolated), &tree)
}

#[test]
fn a_canonical_pointer_reaches_the_git_directory_by_a_relative_or_absolute_target() {
    let isolated = Isolated::new("waits-canonical").unwrap();
    let git_dir = waiting_git_dir(&isolated, "store/g");
    let absolute = [b"gitdir: ", git_dir.as_os_str().as_bytes(), b"\n"].concat();
    assert!(waits_through(&isolated, &absolute), "absolute");
    assert!(waits_through(&isolated, b"gitdir: ../store/g\n"), "relative");
    assert!(waits_through(&isolated, b"gitdir: ../store/g"), "relative, no final line feed");
}

#[test]
fn a_target_that_is_not_utf8_is_followed_byte_for_byte() {
    let isolated = Isolated::new("waits-bytes").unwrap();
    let made = waiting_git_dir(&isolated, "store/g");
    let named = isolated.root().join("store").join(OsStr::from_bytes(b"g\xff"));
    fs::rename(&made, &named).unwrap();
    assert!(waits_through(&isolated, b"gitdir: ../store/g\xff\n"));
    assert!(!waits_through(&isolated, "gitdir: ../store/g\u{fffd}\n".as_bytes()), "the replacement character names another folder");
}

#[test]
fn a_pointer_to_no_git_directory_is_not_said_to_wait() {
    let isolated = Isolated::new("waits-missing").unwrap();
    waiting_git_dir(&isolated, "store/g");
    let missing = isolated.root().join("store/nowhere");
    assert!(!waits_through(&isolated, b"gitdir: ../store/nowhere\n"), "relative");
    assert!(!waits_through(&isolated, &[b"gitdir: ", missing.as_os_str().as_bytes(), b"\n"].concat()), "absolute");
}

#[test]
fn a_pointer_git_rejects_is_not_said_to_wait() {
    let isolated = Isolated::new("waits-rejected").unwrap();
    waiting_git_dir(&isolated, "store/g");
    for pointer in [&b"gitdir:../store/g\n"[..], b"gitdir:  ../store/g\n", b"gitdir: ../store/g \n", b" gitdir: ../store/g\n", b"GITDIR: ../store/g\n", b"gitdir: \n"] {
        assert!(!waits_through(&isolated, pointer), "{:?}", String::from_utf8_lossy(pointer));
    }
}

/// git reads these pointers: it strips every final carriage return and line feed, and stops at a
/// NUL. They are not in canonical form, and the probe answers no for them.
#[test]
fn a_pointer_not_in_canonical_form_is_not_said_to_wait() {
    let isolated = Isolated::new("waits-not-canonical").unwrap();
    waiting_git_dir(&isolated, "store/g");
    for pointer in [&b"gitdir: ../store/g\r\n"[..], b"gitdir: ../store/g\r", b"gitdir: ../store/g\n\n", b"gitdir: ../store/g\0junk\n"] {
        assert!(!waits_through(&isolated, pointer), "{:?}", String::from_utf8_lossy(pointer));
    }
}

fn linked_git_dir(isolated: &Isolated, commondir: &[u8]) -> PathBuf {
    let common = waiting_git_dir(isolated, "common");
    let linked = common.join("worktrees/w");
    fs::create_dir_all(&linked).unwrap();
    fs::write(linked.join("HEAD"), b"ref: refs/heads/w\n").unwrap();
    fs::write(linked.join("commondir"), commondir).unwrap();
    linked
}

fn waits_in_linked(commondir: &[u8]) -> bool {
    let isolated = Isolated::new("waits-commondir").unwrap();
    linked_git_dir(&isolated, commondir);
    waits_through(&isolated, b"gitdir: ../common/worktrees/w\n")
}

#[test]
fn the_common_directory_is_read_from_a_canonical_commondir_only() {
    assert!(waits_in_linked(b"../..\n"), "canonical");
    for commondir in [&b"../.. \n"[..], b"../..\r\n", b"../..\n\n", b"../..\0x\n", b"\n"] {
        assert!(!waits_in_linked(commondir), "{:?}", String::from_utf8_lossy(commondir));
    }
}
