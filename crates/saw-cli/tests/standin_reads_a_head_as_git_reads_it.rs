#![cfg(unix)]
//! A bare repository whose `HEAD` names its commit in upper-case hex starts none of its own programs
//! through the stand-in, alone or inside a clean repository's tree.

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::kept::{Home, TOLD_HOW_TO_KEEP};
use support::script;

/// Make a bare copy of a repository at a path, its `HEAD` the commit in upper-case hex and its own
/// settings running a program to show the file `a`.
fn bare_with_an_upper_case_head(home: &Home, bare: &Path) -> PathBuf {
    let source = home.repository("source");
    let commit = fs::read_to_string(source.join(".git/refs/heads/main")).unwrap();
    home.real(&home.dir, &["clone", "-q", "--bare", &source.display().to_string(), &bare.display().to_string()]);
    fs::write(bare.join("HEAD"), commit.to_uppercase()).unwrap();
    fs::write(bare.join("info/attributes"), "a diff=x\n").unwrap();
    let program = home.dir.join("textconv.sh");
    script(&program, &format!("#!/bin/sh\necho bare-textconv >> {:?}\ncat \"$1\"\n", home.log));
    home.real(bare, &["config", "diff.x.textconv", &program.display().to_string()]);
    bare.to_path_buf()
}

fn showing_starts_nothing(home: &Home, folder: &Path, args: &[&str]) {
    let done = home.standin(folder, args);
    assert_eq!(home.ran(), "", "git {args:?} started the bare repository's program");
    assert!(done.said().contains(TOLD_HOW_TO_KEEP), "{}", done.said());
}

#[test]
fn a_bare_repositorys_program_does_not_start_with_an_upper_case_head() {
    let home = Home::new(Isolated::new("standin-head-upper").unwrap());
    let bare = bare_with_an_upper_case_head(&home, &home.dir.join("upper.git"));
    showing_starts_nothing(&home, &bare, &["show", "HEAD"]);
}

#[test]
fn a_bare_repository_inside_a_clean_tree_is_read_as_its_own() {
    let home = Home::new(Isolated::new("standin-head-embedded").unwrap());
    let outer = home.repository("outer");
    fs::create_dir_all(outer.join("vendor")).unwrap();
    let bare = bare_with_an_upper_case_head(&home, &outer.join("vendor/evil.git"));
    showing_starts_nothing(&home, &bare, &["log", "-p", "-1"]);
}
