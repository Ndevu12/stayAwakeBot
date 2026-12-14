//! Tests for reading a repository's git directory pointers the way git's setup reads them.

#![cfg(unix)]

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use saw_git::git_dir_pointers::{common_dir, gitfile_target, is_git_directory};
use saw_platform::sandbox::Isolated;

fn pointer(isolated: &Isolated, bytes: &[u8]) -> PathBuf {
    isolated.file("repo/.git", bytes).unwrap()
}

fn under(base: &Path, name: &[u8]) -> PathBuf {
    base.join(OsStr::from_bytes(name))
}

#[test]
fn a_gitfile_keeps_every_byte_after_its_exact_prefix_but_trailing_line_ends() {
    let isolated = Isolated::new("pointer-gitfile").unwrap();
    let repo = isolated.root().join("repo");
    for (written, target) in [
        (&b"gitdir: wt \n"[..], &b"wt "[..]),
        (b"gitdir: g\xff\n", b"g\xff"),
        (b"gitdir:  wt", b" wt"),
        (b"gitdir: wt\r\n\r\n", b"wt"),
        (b"gitdir: wt\0rest\n", b"wt"),
    ] {
        assert_eq!(gitfile_target(&pointer(&isolated, written)), Some(under(&repo, target)), "{:?}", String::from_utf8_lossy(written));
    }
    assert_eq!(gitfile_target(&pointer(&isolated, b"gitdir: /abs/wt\n")), Some(PathBuf::from("/abs/wt")));
}

#[test]
fn a_gitfile_without_gits_exact_prefix_or_target_is_malformed() {
    let isolated = Isolated::new("pointer-malformed").unwrap();
    for written in [&b"gitdir:wt\n"[..], b"GITDIR: wt\n", b" gitdir: wt\n", b"gitdir: \n", b"gitdir: "] {
        assert_eq!(gitfile_target(&pointer(&isolated, written)), None, "{:?}", String::from_utf8_lossy(written));
    }
}

#[test]
fn a_commondir_keeps_every_byte_but_trailing_line_ends_and_is_joined_to_the_git_directory() {
    let isolated = Isolated::new("pointer-commondir").unwrap();
    let git_dir = isolated.folder("wt").unwrap();
    assert_eq!(common_dir(&git_dir), Some(git_dir.clone()));
    fs::write(git_dir.join("commondir"), b"../c2 \n").unwrap();
    assert_eq!(common_dir(&git_dir), Some(git_dir.join("../c2 ")));
    fs::write(git_dir.join("commondir"), b"/abs/c\r\n").unwrap();
    assert_eq!(common_dir(&git_dir), Some(PathBuf::from("/abs/c")));
}

#[test]
fn a_git_directory_needs_a_head_and_objects_and_refs_in_its_common_directory() {
    let isolated = Isolated::new("pointer-git-directory").unwrap();
    let git_dir = isolated.folder("wt").unwrap();
    assert!(!is_git_directory(&git_dir));
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    assert!(!is_git_directory(&git_dir));
    let common = isolated.folder("c2 ").unwrap();
    for folder in ["objects", "refs"] {
        fs::create_dir(common.join(folder)).unwrap();
    }
    fs::write(git_dir.join("commondir"), b"../c2 \n").unwrap();
    assert!(is_git_directory(&git_dir));
    fs::write(git_dir.join("commondir"), b"../c2\n").unwrap();
    assert!(!is_git_directory(&git_dir));
}
