//! Tests what the commands do with a config that holds a key saw does not know: one named with `-c` is refused, and the
//! hooks name the key and still judge what arrives.

#![cfg(unix)]

mod support;

use std::fs;

use saw_platform::sandbox::Isolated;
use support::hooked_repository::Hooked;
use support::payload_repository::{commit_the_payload, saw};

const MISPLACED: &str = "security:\n  allowlist: []\n";
const NAMED: &str = "has a key saw does not know: `security`. `allowlist` belongs at the top level. Correct it";

#[test]
fn a_scan_and_an_install_refuse_such_a_config_and_name_the_key() {
    let hooked = Hooked::with_config(Isolated::new("config-key-refused").unwrap(), "allowlist: []\n");
    let config = hooked.sandbox.root().join("misplaced.yml");
    fs::write(&config, MISPLACED).unwrap();
    let config = config.to_str().unwrap();
    for command in [vec!["scan", ".", "-c", config], vec!["scan", ".", "--json", "-c", config], vec!["fix", "-c", config], vec!["hook", "install", "-c", config]] {
        let done = saw(&hooked.sandbox, &hooked.repo, &command, None);
        assert_eq!(done.code, Some(2), "{command:?}: {}", done.said());
        assert!(done.said().contains(NAMED), "{command:?}: {}", done.said());
    }
}

#[test]
fn the_hooks_name_the_key_and_still_find_a_worm() {
    let hooked = Hooked::with_config(Isolated::new("config-key-hooks").unwrap(), MISPLACED);
    commit_the_payload(&hooked.sandbox, &hooked.repo);
    for done in [hooked.clone_hook(), hooked.push_hook()] {
        assert_eq!(done.code, Some(1), "{}", done.said());
        assert!(done.said().contains("WORM DETECTED") && done.said().contains(NAMED), "{}", done.said());
    }
}
