#![cfg(unix)]
//! The stand-in checks an incoming update with saw's engine in its own process: it starts no saw
//! program, and brings the update in once the check is clean.

mod support;

use std::path::Path;

use saw_platform::sandbox::Isolated;
use support::upstream::Upstream;
use support::{run_in, variable, STANDIN};

#[test]
fn a_fetched_update_saw_must_check_is_checked_and_brought_in_with_no_saw_program_started() {
    let sandbox = Isolated::new("standin-checks-in-its-own-process").unwrap();
    let upstream = Upstream::new(&sandbox);
    let mut variables = upstream.variables();
    variables.push(variable("SAW_REAL_GIT", &upstream.git));
    let pulled = run_in(Path::new(STANDIN), &["git", "merge", "--ff-only", "origin/main"], &upstream.clone, &variables);
    assert!(pulled.success(), "{}", pulled.said());
    assert!(upstream.arrived(), "the checked update was not brought in: {}", pulled.said());
    assert!(!upstream.saw_was_started(), "the stand-in started the saw program SAW_BIN names");
}
