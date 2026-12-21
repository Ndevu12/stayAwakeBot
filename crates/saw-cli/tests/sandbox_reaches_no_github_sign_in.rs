#![cfg(unix)]
//! The variables saw-cli tests run saw with reach no GitHub sign-in of the machine running them.

mod support;

use std::path::Path;

use saw_platform::sandbox::Isolated;
use support::kept::Home;
use support::run_in;

#[test]
fn the_github_cli_finds_no_sign_in_with_the_test_variables() {
    let home = Home::new(Isolated::new("no-github-sign-in").unwrap());
    let Some(gh) = ["/usr/bin/gh", "/bin/gh"].into_iter().map(Path::new).find(|path| path.is_file()) else { return };
    let done = run_in(gh, &["auth", "token"], &home.dir, &home.variables());
    assert!(!done.success(), "gh found a sign-in");
    assert!(done.stdout.is_empty(), "gh printed {} bytes of a token", done.stdout.len());
}
