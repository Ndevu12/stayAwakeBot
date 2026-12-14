//! The command a standing approval rule grants is named, and risky ones are picked out.

use saw_domains::host::risky_commands::{invoked_by, named_anywhere, named_in};

#[test]
fn the_command_a_rule_grants_is_named() {
    assert_eq!(invoked_by("Bash(FOO=1 /usr/bin/curl -s x)").unwrap().as_deref(), Some("curl"));
    assert_eq!(invoked_by("npx:*").unwrap().as_deref(), Some("npx"));
    assert_eq!(invoked_by("Bash()").unwrap(), None);
    assert_eq!(named_in("Bash(git push)").unwrap(), Vec::<String>::new());
    assert_eq!(named_in("Bash('sh' -c)").unwrap(), ["sh"]);
}

#[test]
fn risky_commands_in_a_text_are_named_in_order() {
    assert_eq!(named_anywhere("Run NPM then Curl; rm-rf").unwrap(), ["curl", "npm"]);
}
