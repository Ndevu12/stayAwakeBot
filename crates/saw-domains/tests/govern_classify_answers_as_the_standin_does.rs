//! `saw govern classify` answers a command as saw's git stand-in decides it: one saw lets through
//! runs with saw's settings, one saw cannot check or asks about first is checked with the reason.
#![cfg(unix)]

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use saw_domains::govern::classify::{classify, Classified};
use saw_git::governed::replay::NOT_REPLAYED;
use saw_platform::sandbox::Isolated;

const SETTINGS: &str = "[core]\n\trepositoryformatversion = 0\n\tbare = false\n";

fn environment(isolated: &Isolated) -> HashMap<String, String> {
    let mut variables: HashMap<String, String> = isolated.sandbox().env().variables().clone().into_iter().collect();
    variables.insert("XDG_STATE_HOME".into(), isolated.root().join("state").display().to_string());
    variables
}

/// Lay out a repository by hand and return its top folder.
fn repository(isolated: &Isolated) -> PathBuf {
    let top = fs::canonicalize(isolated.folder("repo").unwrap()).unwrap();
    for folder in ["objects", "refs/heads", "hooks"] {
        fs::create_dir_all(top.join(".git").join(folder)).unwrap();
    }
    fs::write(top.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(top.join(".git/config"), SETTINGS).unwrap();
    top
}

fn asked(isolated: &Isolated, folder: &Path, args: &[&str]) -> Classified {
    let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
    classify(&folder.display().to_string(), "git", &args, &environment(isolated))
}

#[test]
fn a_worktree_command_that_brings_nothing_runs_with_saws_settings() {
    let isolated = Isolated::new("classify-worktree-nothing").unwrap();
    let top = repository(&isolated);
    for args in [&["worktree", "list"][..], &["worktree", "prune"], &["worktree", "remove", "../elsewhere"]] {
        let answer = asked(&isolated, &top, args);
        assert!(answer.readable && !answer.brings_files && !answer.checked, "{args:?}: {answer:?}");
        assert!(answer.run_with.is_some(), "{args:?}: {answer:?}");
    }
}

#[test]
fn a_worktree_add_is_checked_with_the_reason_it_is_left_undone() {
    let isolated = Isolated::new("classify-worktree-add").unwrap();
    let top = repository(&isolated);
    let answer = asked(&isolated, &top, &["worktree", "add", "-b", "x", "../x", "HEAD"]);
    assert!(answer.brings_files && answer.checked, "{answer:?}");
    assert_eq!(answer.reason.as_deref(), Some(NOT_REPLAYED));
    assert!(answer.run_with.is_none());
}

#[test]
fn a_command_the_standin_asks_about_first_is_checked_with_the_reason() {
    let isolated = Isolated::new("classify-asks-first").unwrap();
    let top = repository(&isolated);
    fs::write(top.join("watch"), "#!/bin/sh\n").unwrap();
    let answer = asked(&isolated, &top, &["-c", "core.fsmonitor=./watch", "worktree", "list"]);
    assert!(answer.checked && answer.run_with.is_none(), "{answer:?}");
    assert!(answer.reason.as_deref().is_some_and(|reason| reason.contains("core.fsmonitor")), "{:?}", answer.reason);
}

#[test]
fn a_bundle_read_and_an_archive_to_the_output_run_with_saws_settings() {
    let isolated = Isolated::new("classify-bundle-archive").unwrap();
    let top = repository(&isolated);
    let read_only: [&[&str]; 5] = [
        &["bundle", "verify", "--quiet", "../saved.bundle"],
        &["bundle", "list-heads", "../saved.bundle"],
        &["archive", "HEAD"],
        &["archive", "--format=tar", "--prefix=copy/", "-v", "HEAD", "src"],
        &["archive", "-9", "--format=zip", "HEAD"],
    ];
    for args in read_only {
        let answer = asked(&isolated, &top, args);
        assert!(answer.readable && !answer.brings_files && !answer.checked, "{args:?}: {answer:?}");
        assert!(answer.run_with.is_some(), "{args:?}: {answer:?}");
    }
}

#[test]
fn an_archive_that_writes_runs_or_fetches_and_a_bundle_create_are_checked_with_the_reason() {
    let isolated = Isolated::new("classify-bundle-archive-checked").unwrap();
    let top = repository(&isolated);
    let named: [&[&str]; 6] = [
        &["archive", "-o", "out.tar", "HEAD"],
        &["archive", "--output=out.tar", "HEAD"],
        &["archive", "--remote=../other", "HEAD"],
        &["archive", "--remote", "../other", "--exec=upload", "HEAD"],
        &["archive", "--an-option-git-does-not-list", "HEAD"],
        &["bundle", "create", "../saved.bundle", "--all"],
    ];
    for args in named {
        let answer = asked(&isolated, &top, args);
        assert!(answer.checked && answer.run_with.is_none(), "{args:?}: {answer:?}");
        assert!(answer.reason.is_some(), "{args:?}: {answer:?}");
    }
    let bundled = asked(&isolated, &top, &["bundle", "create", "../saved.bundle", "--all"]);
    assert_eq!(bundled.reason.as_deref(), Some("the command writes a file saw does not check; have git write it to standard output instead"));
}

#[test]
fn a_bundle_written_to_the_output_runs_with_saws_settings() {
    let isolated = Isolated::new("classify-bundle-output").unwrap();
    let top = repository(&isolated);
    let to_the_output: [&[&str]; 4] = [
        &["bundle", "create", "-", "--all"],
        &["bundle", "create", "-q", "-", "main"],
        &["bundle", "create", "--version=3", "--progress", "-", "--branches", "--since=2.weeks"],
        &["bundle", "create", "--", "-", "--all"],
    ];
    for args in to_the_output {
        let answer = asked(&isolated, &top, args);
        assert!(answer.readable && !answer.brings_files && !answer.checked, "{args:?}: {answer:?}");
        assert!(answer.run_with.is_some(), "{args:?}: {answer:?}");
    }
}

#[test]
fn a_bundle_whose_revisions_write_a_file_or_that_names_one_is_checked_with_the_reason() {
    let isolated = Isolated::new("classify-bundle-output-checked").unwrap();
    let top = repository(&isolated);
    let writes: [&[&str]; 4] = [
        &["bundle", "create", "-", "--output=../opened", "--all"],
        &["bundle", "create", "-", "--outp=../opened", "--all"],
        &["bundle", "create", "./-", "--all"],
        &["bundle", "create", "--version", "-", "../saved.bundle", "--all"],
    ];
    for args in writes {
        let answer = asked(&isolated, &top, args);
        assert!(answer.checked && answer.run_with.is_none(), "{args:?}: {answer:?}");
        assert_eq!(answer.reason.as_deref(), Some("the command writes a file saw does not check; have git write it to standard output instead"), "{args:?}");
    }
    let unlisted = asked(&isolated, &top, &["bundle", "create", "-", "--an-option-git-does-not-list", "--all"]);
    assert!(unlisted.checked && unlisted.run_with.is_none() && unlisted.reason.is_some(), "{unlisted:?}");
}

#[test]
fn a_command_that_writes_a_file_is_told_the_way_to_standard_output_that_fits_it() {
    let isolated = Isolated::new("classify-written-file-advice").unwrap();
    let top = repository(&isolated);
    let to_standard_output = "the command writes a file saw does not check; have git write it to standard output instead";
    let told: [(&[&str], String); 5] = [
        (&["diff", "--output=../changes.diff"], to_standard_output.to_string()),
        (&["archive", "-o", "../archive.zip", "HEAD"], format!("{to_standard_output}, naming its format with --format")),
        (&["gc", "--expire-to=../expired"], "the command writes a file saw does not check".to_string()),
        (&["repack", "--filter-to=../kept"], "the command writes a file saw does not check".to_string()),
        (&["credential-store", "--file=../store", "get"], "the command writes a file saw does not check".to_string()),
    ];
    for (args, reason) in told {
        let answer = asked(&isolated, &top, args);
        assert!(answer.checked && answer.run_with.is_none(), "{args:?}: {answer:?}");
        assert_eq!(answer.reason.as_deref(), Some(reason.as_str()), "{args:?}");
    }
}
