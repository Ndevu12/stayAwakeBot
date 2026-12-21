//! Tests for the public checks that tell a hook script saw installs from an edited copy of one.

use saw_engine::examiner::registry::saws_own_hooks;
use saw_git::hook_scripts::render;

#[test]
fn a_hook_saw_installs_is_exactly_saws() {
    let hooks = saws_own_hooks();
    let script = render("post-checkout", "/usr/bin/saw", None).expect("saw writes a script");
    assert_eq!(((hooks.claims_to_be_saws)(&script), (hooks.is_exactly_saws)(&script)), (Ok(true), Ok(true)));
}

#[test]
fn an_edited_copy_that_keeps_the_header_only_claims_to_be_saws() {
    let hooks = saws_own_hooks();
    let script = render("post-checkout", "/usr/bin/saw", None).expect("saw writes a script");
    let edited = format!("{script}echo edited\n");
    assert_eq!(((hooks.claims_to_be_saws)(&edited), (hooks.is_exactly_saws)(&edited)), (Ok(true), Ok(false)));
    assert_eq!(((hooks.claims_to_be_saws)("#!/bin/sh\necho hello\n"), (hooks.is_exactly_saws)("#!/bin/sh\necho hello\n")), (Ok(false), Ok(false)));
}
