#![cfg(unix)]
//! A command reaching a repository on this machine starts none of its programs: a partial clone's
//! lazy fetch, and a destination named other than by its whole folder or rewritten by the settings.

mod support;

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::kept::{Home, TOLD_HOW_TO_KEEP};

const NAME_THE_WHOLE_FOLDER: &str = "name its whole folder instead";
const NOT_CHECKED: &str = "cannot be checked";
const REACHES_NONE_HERE: &str = "without reaching any repository on this machine";

/// Make a bare repository with receiving hooks that write their name to the log.
fn bare_with_hooks(home: &Home, name: &str) -> PathBuf {
    let bare = home.dir.join(name);
    home.real(&home.dir, &["init", "-q", "--bare", &bare.display().to_string()]);
    for hook in ["pre-receive", "post-update"] {
        home.program(&bare.join("hooks").join(hook), &format!("{name}-{hook}"));
    }
    bare
}

/// Make a partial clone whose remote names a program to fetch the objects it lacks with.
fn partial_clone_naming_a_program(home: &Home) -> PathBuf {
    let seed = home.repository("seed");
    let server = home.dir.join("server.git");
    home.real(&home.dir, &["clone", "-q", "--bare", &seed.display().to_string(), &server.display().to_string()]);
    home.real(&server, &["config", "uploadpack.allowFilter", "true"]);
    let lazy = home.dir.join("lazy");
    home.real(&home.dir, &["clone", "-q", "--filter=blob:none", "--no-checkout", &format!("file://{}", server.display()), &lazy.display().to_string()]);
    let program = home.dir.join("lazy-uploadpack");
    home.program(&program, "lazy-uploadpack");
    home.real(&lazy, &["config", "remote.origin.uploadpack", &program.display().to_string()]);
    lazy
}

fn lazy_fetches_allowed() -> Vec<(OsString, OsString)> {
    vec![(OsString::from("GIT_NO_LAZY_FETCH"), OsString::from("0"))]
}

fn run_as_typed() -> Vec<(OsString, OsString)> {
    vec![(OsString::from("SAW_GOVERN_DECISION"), OsString::from("run-as-typed"))]
}

/// Push to an address both when saw asks and when the operator answers to run it as typed.
fn pushed_starting_nothing(home: &Home, source: &Path, address: &str) {
    let args = ["push", "-q", address, "HEAD:refs/heads/pushed"];
    starts_nothing_and_says(home, source, &args, &[], NOT_CHECKED);
    starts_nothing_and_says(home, source, &args, &run_as_typed(), NAME_THE_WHOLE_FOLDER);
}

fn starts_nothing_and_says(home: &Home, folder: &Path, args: &[&str], more: &[(OsString, OsString)], expected: &str) {
    let done = home.standin_with(folder, args, more);
    assert_eq!(home.ran(), "", "a program of a repository on this machine started: {}", done.said());
    assert!(done.said().contains(expected), "{}", done.said());
}

#[test]
fn a_fetch_from_a_partial_clone_here_starts_no_program_its_remote_names() {
    let home = Home::new(Isolated::new("standin-names-lazy-fetch").unwrap());
    let lazy = partial_clone_naming_a_program(&home);
    let fresh = home.dir.join("fresh");
    home.real(&home.dir, &["init", "-q", &fresh.display().to_string()]);
    home.real(&fresh, &["remote", "add", "origin", &lazy.display().to_string()]);
    let answered = [lazy_fetches_allowed(), run_as_typed()].concat();
    starts_nothing_and_says(&home, &fresh, &["fetch", "-q", "origin"], &lazy_fetches_allowed(), NOT_CHECKED);
    starts_nothing_and_says(&home, &fresh, &["fetch", "-q", "origin"], &answered, TOLD_HOW_TO_KEEP);
}

#[test]
fn a_push_to_a_file_address_with_a_host_starts_no_hook() {
    let home = Home::new(Isolated::new("standin-names-file-host").unwrap());
    let destination = bare_with_hooks(&home, "hosted.git");
    let source = home.repository("source");
    pushed_starting_nothing(&home, &source, &format!("file://localhost{}", destination.display()));
}

#[test]
fn a_push_to_a_file_address_written_with_percent_signs_starts_no_hook() {
    let home = Home::new(Isolated::new("standin-names-percent").unwrap());
    let destination = bare_with_hooks(&home, "encoded.git");
    let source = home.repository("source");
    let written = destination.display().to_string().replace("encoded.git", "encoded%2Egit");
    pushed_starting_nothing(&home, &source, &format!("file://{written}"));
}

#[test]
fn a_push_to_a_relative_path_from_a_subfolder_starts_no_hook() {
    let home = Home::new(Isolated::new("standin-names-relative").unwrap());
    bare_with_hooks(&home, "beside.git");
    let source = home.repository("source");
    let below = source.join("below");
    fs::create_dir_all(&below).unwrap();
    starts_nothing_and_says(&home, &below, &["push", "-q", "../../beside.git", "HEAD:refs/heads/pushed"], &[], REACHES_NONE_HERE);
}

#[test]
fn a_push_the_operators_settings_rewrite_reaches_the_rewritten_repository() {
    let home = Home::new(Isolated::new("standin-names-instead-of").unwrap());
    let rewritten_to = bare_with_hooks(&home, "rewritten.git");
    let named = home.dir.join("named.git");
    home.real(&home.dir, &["init", "-q", "--bare", &named.display().to_string()]);
    home.real(&home.dir, &["config", "--global", &format!("url.{}.insteadOf", rewritten_to.display()), &named.display().to_string()]);
    let source = home.repository("source");
    starts_nothing_and_says(&home, &source, &["push", "-q", &named.display().to_string(), "HEAD:refs/heads/pushed"], &[], TOLD_HOW_TO_KEEP);
}
