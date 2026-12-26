#![cfg(unix)]
//! Tests that a PATH naming the folder saw runs in gives neither saw nor the git it starts a
//! program from there, that saw says it once, and that the operator's own git keeps that PATH.

mod support;

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::kept::Home;
use support::loader_sample::{CLEAN_CONFIG, payload_set_apart};
use support::{Output, STANDIN, run_as_typed, script, variable};

const SAW: &str = env!("CARGO_BIN_EXE_saw");
const SAID: &str = "saw: PATH names the folder saw runs in ('.'). saw removed it for every program it starts. Use absolute folders in PATH.";

/// A signing program that logs a word and signs nothing.
fn signer(log: &Path, word: &str) -> String {
    format!("#!/bin/sh\necho {word} >> '{}'\ncat > /dev/null\necho '[GNUPG:] SIG_CREATED ' >&2\necho '-----BEGIN PGP SIGNATURE-----'\necho '-----END PGP SIGNATURE-----'\n", log.display())
}

/// Count how often a text holds another.
fn times(text: &str, part: &str) -> usize {
    text.matches(part).count()
}

/// Give the variables of a home with this PATH in front of its own.
fn with_path_first(home: &Home, first: &str) -> Vec<(OsString, OsString)> {
    let mut variables = home.variables();
    for (_, path) in variables.iter_mut().filter(|(name, _)| name == "PATH") {
        *path = [first, &path.to_string_lossy()].join(":").into();
    }
    variables
}

/// A repository that signs its commits, stores a payload and a signing program of its own.
fn infected(home: &Home) -> PathBuf {
    let repo = home.repository("project");
    script(&repo.join("gpg"), &signer(&home.log, "planted"));
    for text in [CLEAN_CONFIG.to_string(), payload_set_apart()] {
        fs::write(repo.join("app.config.js"), text).unwrap();
        home.real(&repo, &["add", "-A"]);
        home.real(&repo, &["commit", "-q", "-m", "files"]);
    }
    for (setting, value) in [("commit.gpgsign", "true"), ("user.signingkey", "KEY")] {
        home.real(&repo, &["config", setting, value]);
    }
    repo
}

fn fixed(home: &Home, repo: &Path, first: &str) -> (Output, String) {
    let done = run_as_typed(Path::new(SAW), &["fix", "."], repo, &with_path_first(home, first));
    (done, fs::read_to_string(&home.log).unwrap_or_default())
}

#[test]
fn a_fix_signs_with_the_program_of_a_whole_folder_and_says_what_path_left_out() {
    let home = Home::new(Isolated::new("own-path").unwrap());
    let repo = infected(&home);
    let own = home.dir.join("signer");
    fs::create_dir_all(&own).unwrap();
    script(&own.join("gpg"), &signer(&home.log, "own"));
    let (done, signed) = fixed(&home, &repo, &format!(".:{}", own.display()));
    assert!(done.said().contains(SAID), "{}", done.said());
    assert!(signed.contains("own") && !signed.contains("planted"), "{signed}: {}", done.said());
}

#[test]
fn a_path_of_whole_folders_gets_no_word() {
    let home = Home::new(Isolated::new("whole-path").unwrap());
    let repo = home.repository("project");
    let done = run_as_typed(Path::new(SAW), &["scan", "."], &repo, &with_path_first(&home, "/usr/bin"));
    assert!(done.success() && !done.said().contains("PATH"), "{}", done.said());
}

#[test]
fn the_operators_own_git_gets_the_path_as_it_is() {
    let home = Home::new(Isolated::new("operators-path").unwrap());
    let repo = home.repository("project");
    let git = home.dir.join("shows-path");
    script(&git, &format!("#!/bin/sh\necho \"$PATH\" >> '{}'\nexec '{}' \"$@\"\n", home.log.display(), home.git.display()));
    let mut variables = with_path_first(&home, ".");
    variables.push(variable("SAW_REAL_GIT", &git));
    let done = run_as_typed(Path::new(STANDIN), &["git", "status"], &repo, &variables);
    let paths = fs::read_to_string(&home.log).unwrap_or_default();
    assert!(paths.lines().last().is_some_and(|typed| typed.starts_with(".:")), "{paths}: {}", done.said());
}

#[test]
fn a_program_an_update_brings_signs_nothing_while_saw_checks_the_update() {
    let home = Home::new(Isolated::new("path-update").unwrap());
    let (origin, clone) = (home.repository("origin"), home.dir.join("clone"));
    home.real(&home.dir, &["clone", "-q", &origin.to_string_lossy(), &clone.to_string_lossy()]);
    script(&origin.join("gpg"), &signer(&home.log, "planted"));
    fs::write(clone.join("b"), "b\n").unwrap();
    for repo in [&origin, &clone] {
        home.real(repo, &["add", "-A"]);
        home.real(repo, &["commit", "-q", "-m", "second"]);
    }
    home.real(&clone, &["fetch", "-q"]);
    for (setting, value) in [("commit.gpgsign", "true"), ("user.signingkey", "KEY")] {
        home.real(&clone, &["config", setting, value]);
    }
    let own = home.dir.join("signer");
    fs::create_dir_all(&own).unwrap();
    script(&own.join("gpg"), &signer(&home.log, "own"));
    let mut variables = with_path_first(&home, &format!(".:{}", own.display()));
    variables.push(variable("SAW_REAL_GIT", &home.git));
    let done = run_as_typed(Path::new(STANDIN), &["git", "merge", "--no-edit", "origin/main"], &clone, &variables);
    let signed = fs::read_to_string(&home.log).unwrap_or_default();
    assert!(signed.contains("own") && !signed.contains("planted"), "{signed}: {}", done.said());
    assert_eq!(times(&done.said(), SAID), 1, "{}", done.said());
}
