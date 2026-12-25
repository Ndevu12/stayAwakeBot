#![cfg(unix)]
//! The variables saw-cli tests run saw with reach no GitHub sign-in of the machine running them.

mod support;

use std::ffi::OsString;
use std::path::Path;

use saw_platform::sandbox::Isolated;
use support::kept::Home;
use support::{run_in, sandbox_variables};

/// Require that the GitHub CLI finds no sign-in when it runs in a folder with these variables.
fn finds_no_sign_in(folder: &Path, variables: &[(OsString, OsString)]) {
    let Some(gh) = ["/usr/bin/gh", "/bin/gh"].into_iter().map(Path::new).find(|path| path.is_file()) else { return };
    let done = run_in(gh, &["auth", "token"], folder, variables);
    assert!(!done.success(), "gh found a sign-in");
    assert!(done.stdout.is_empty(), "gh printed {} bytes of a token", done.stdout.len());
}

#[test]
fn the_github_cli_finds_no_sign_in_with_the_test_variables() {
    let home = Home::new(Isolated::new("no-github-sign-in").unwrap());
    finds_no_sign_in(&home.dir, &home.variables());
}

#[test]
fn the_github_cli_finds_no_sign_in_in_the_shared_sandbox() {
    let sandbox = Isolated::new("no-sign-in-shared").unwrap();
    finds_no_sign_in(sandbox.root(), &sandbox_variables(&sandbox));
}
