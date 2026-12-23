//! Tests that saw's hooks go into and come out of exactly the folder named, beside a folder whose name
//! is shown the same, and that a push to such a path is judged.

#![cfg(target_os = "linux")]

mod support;

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::Output;
use support::payload_repository::{commit_the_payload, git, ran, repository_named};

const EVENTS: [&str; 4] = ["post-checkout", "post-merge", "post-rewrite", "pre-push"];

/// Run a shell line in a folder, `$SAW` the built saw and `$E` a byte that is not UTF-8.
fn typed(sandbox: &Isolated, folder: &Path, line: &str) -> Output {
    let script = format!("SAW=$0; E=$(printf '\\351'); {line}");
    ran(sandbox, Path::new("/bin/sh"), &["-c", &script, env!("CARGO_BIN_EXE_saw")], folder, None)
}

/// Make the repository `caf\xe9` and beside it one whose name is what `caf\xe9` is shown as.
fn named_and_shown_alike(sandbox: &Isolated) -> (PathBuf, PathBuf) {
    (repository_named(sandbox, OsStr::from_bytes(b"caf\xe9")), repository_named(sandbox, OsStr::new("caf\u{fffd}")))
}

fn hooks_in(repo: &Path) -> Vec<&'static str> {
    EVENTS.into_iter().filter(|event| repo.join(".git/hooks").join(event).exists()).collect()
}

#[test]
fn hooks_go_into_and_come_out_of_the_repository_named_alone() {
    let sandbox = Isolated::new("hooks-exact").unwrap();
    let (named, shown_alike) = named_and_shown_alike(&sandbox);
    let installed = typed(&sandbox, sandbox.root(), "\"$SAW\" hook install \"caf$E\"");
    assert_eq!((hooks_in(&named), hooks_in(&shown_alike)), (EVENTS.to_vec(), vec![]), "{}", installed.said());
    EVENTS.iter().for_each(|event| fs::remove_file(named.join(".git/hooks").join(event)).unwrap());
    let repaired = typed(&sandbox, sandbox.root(), "\"$SAW\" hook repair");
    assert_eq!((hooks_in(&named), hooks_in(&shown_alike)), (EVENTS.to_vec(), vec![]), "{}", repaired.said());
    let removed = typed(&sandbox, sandbox.root(), "\"$SAW\" hook uninstall");
    assert_eq!((hooks_in(&named), hooks_in(&shown_alike)), (vec![], vec![]), "{}", removed.said());
}

#[test]
fn removing_the_hooks_leaves_none_behind_in_either() {
    let sandbox = Isolated::new("hooks-both").unwrap();
    let (named, shown_alike) = named_and_shown_alike(&sandbox);
    typed(&sandbox, sandbox.root(), "\"$SAW\" hook install \"caf$E\" caf\u{fffd}");
    assert_eq!((hooks_in(&named), hooks_in(&shown_alike)), (EVENTS.to_vec(), EVENTS.to_vec()));
    typed(&sandbox, sandbox.root(), "\"$SAW\" hook uninstall");
    assert_eq!((hooks_in(&named), hooks_in(&shown_alike)), (vec![], vec![]));
}

#[test]
fn an_install_run_inside_the_repository_gives_it_the_hooks() {
    let sandbox = Isolated::new("hooks-inside").unwrap();
    let (named, shown_alike) = named_and_shown_alike(&sandbox);
    let installed = typed(&sandbox, &named, "\"$SAW\" hook install");
    assert_eq!((hooks_in(&named), hooks_in(&shown_alike)), (EVENTS.to_vec(), vec![]), "{}", installed.said());
}

#[test]
fn a_config_no_hook_can_name_is_refused_and_nothing_is_installed() {
    let sandbox = Isolated::new("hooks-config").unwrap();
    let (named, shown_alike) = named_and_shown_alike(&sandbox);
    for folder in [&named, &shown_alike] {
        fs::write(folder.join("saw.yml"), "settings: {}\n").unwrap();
    }
    let refused = typed(&sandbox, &named, "\"$SAW\" hook install -c saw.yml");
    assert_eq!(refused.code, Some(2), "{}", refused.said());
    assert!(refused.said().contains("No hooks were put in place: the path of the named config is not UTF-8"), "{}", refused.said());
    assert_eq!((hooks_in(&named), hooks_in(&shown_alike)), (vec![], vec![]));
}

#[test]
fn a_push_to_a_path_that_is_not_utf_8_is_judged() {
    let sandbox = Isolated::new("hooks-push").unwrap();
    let repo = repository_named(&sandbox, OsStr::new("repo"));
    typed(&sandbox, sandbox.root(), "/usr/bin/env git init -q --bare \"up-caf$E.git\"");
    typed(&sandbox, &repo, "/usr/bin/env git remote add origin \"../up-caf$E.git\"");
    commit_the_payload(&sandbox, &repo);
    let head = git(&sandbox, &repo, &["rev-parse", "HEAD"]);
    for given in ["origin \"../up-caf$E.git\"", "\"../up-caf$E.git\" \"../up-caf$E.git\""] {
        let judged = typed(&sandbox, &repo, &format!("printf 'refs/heads/main {head} refs/heads/main {}\\n' | \"$SAW\" hook run pre-push {given}", support::payload_repository::NO_COMMIT));
        assert_eq!(judged.code, Some(1), "{given}: {}", judged.said());
    }
}
