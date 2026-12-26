//! Tests that the git of a governed check and of an apply runs hooks from saw's lasting empty
//! folder, which outlasts the run, and that a check says why when that folder cannot be used.

use std::fs;

use saw_domains::govern::apply::with_governing;
use saw_domains::govern::no_hooks::no_hooks_folder;
use saw_domains::govern::prepare::checking_git;
use saw_platform::sandbox::{Isolated, Sandbox};

#[test]
fn a_check_and_an_apply_run_hooks_from_the_folder_that_outlasts_the_run() {
    let isolated = Isolated::new("governed-hooks-lasting").unwrap();
    let lasting = no_hooks_folder(isolated.sandbox().env()).unwrap();
    let applying = with_governing(isolated.sandbox().env(), |governing| governing.git.folders.empty_hooks.clone()).unwrap();
    let sandbox = Sandbox::new(isolated.sandbox().env().clone());
    let checking = checking_git(&sandbox).unwrap().folders.empty_hooks;
    assert_eq!((&applying, &checking), (&lasting, &lasting));
    assert!(!lasting.starts_with(sandbox.scratch().root().unwrap()), "{}", lasting.display());
}

#[test]
fn a_check_says_why_when_the_lasting_hooks_folder_holds_a_file() {
    let isolated = Isolated::new("governed-hooks-not-empty").unwrap();
    let lasting = no_hooks_folder(isolated.sandbox().env()).unwrap();
    fs::write(lasting.join("post-checkout"), "#!/bin/sh\n").unwrap();
    let sandbox = Sandbox::new(isolated.sandbox().env().clone());
    let why = checking_git(&sandbox).err().expect("the check stops");
    assert!(why.contains("holds files; remove them"), "{why}");
}
