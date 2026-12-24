//! Tests that a hook whose config is gone still judges what arrives and what is pushed, and that one
//! whose config cannot be read says nothing is known to be clean.

#![cfg(unix)]

mod support;

use std::fs;

use saw_platform::sandbox::Isolated;
use support::hooked_repository::Hooked;
use support::payload_repository::{NO_COMMIT, commit_the_payload, saw};

const NOT_FOUND: &str = "the config your hooks scan with was not found";
const NAME_IT_AGAIN: &str = "saw hook install -c <your config>";

#[test]
fn a_worm_is_found_on_arrival_and_on_push_with_the_config_gone() {
    let hooked = Hooked::with_config(Isolated::new("config-gone-worm").unwrap(), "allowlist: []\n");
    commit_the_payload(&hooked.sandbox, &hooked.repo);
    fs::remove_file(&hooked.config).unwrap();
    for done in [hooked.clone_hook(), hooked.push_hook()] {
        assert_eq!(done.code, Some(1), "{}", done.said());
        for words in ["WORM DETECTED", NOT_FOUND, NAME_IT_AGAIN, "saw.yml"] {
            assert!(done.said().contains(words), "{words}: {}", done.said());
        }
    }
}

#[test]
fn a_clean_arrival_with_the_config_gone_says_the_config_was_not_found() {
    let hooked = Hooked::with_config(Isolated::new("config-gone-clean").unwrap(), "allowlist: []\n");
    assert!(!hooked.clone_hook().said().contains(NOT_FOUND));
    fs::remove_file(&hooked.config).unwrap();
    for done in [hooked.clone_hook(), hooked.push_hook()] {
        assert_eq!(done.code, Some(0), "{}", done.said());
        assert!(done.said().contains(NOT_FOUND), "{}", done.said());
    }
}

#[test]
fn a_config_elsewhere_in_the_repository_does_not_replace_the_one_that_is_gone() {
    let allowing = "allowlist:\n  - path_glob: '**'\n    reason: mine\n";
    let hooked = Hooked::with_config(Isolated::new("config-gone-planted").unwrap(), "allowlist: []\n");
    fs::create_dir_all(hooked.repo.join("config")).unwrap();
    fs::write(hooked.repo.join("config/security.yml"), allowing).unwrap();
    fs::write(hooked.repo.join("saw.yml"), allowing).unwrap();
    commit_the_payload(&hooked.sandbox, &hooked.repo);
    fs::remove_file(&hooked.config).unwrap();
    for done in [hooked.clone_hook(), hooked.push_hook()] {
        assert_eq!(done.code, Some(1), "{}", done.said());
    }
}

#[test]
fn the_config_the_install_recorded_counts_as_gone_too() {
    let hooked = Hooked::with_config(Isolated::new("config-gone-recorded").unwrap(), "allowlist: []\n");
    let installed = saw(&hooked.sandbox, &hooked.repo, &["hook", "install", "--config", hooked.config.to_str().unwrap()], None);
    assert!(installed.success(), "{}", installed.said());
    commit_the_payload(&hooked.sandbox, &hooked.repo);
    fs::remove_file(&hooked.config).unwrap();
    let done = saw(&hooked.sandbox, &hooked.repo, &["hook", "run", "post-checkout", NO_COMMIT, &hooked.head(), "1"], None);
    assert_eq!(done.code, Some(1), "{}", done.said());
    assert!(done.said().contains(NOT_FOUND), "{}", done.said());
}

#[test]
fn a_config_that_cannot_be_read_leaves_nothing_known_to_be_clean() {
    for config in ["settings: [\n", "allowlist: 5\n", "- a list\n"] {
        let hooked = Hooked::with_config(Isolated::new("config-unreadable").unwrap(), config);
        commit_the_payload(&hooked.sandbox, &hooked.repo);
        for done in [hooked.clone_hook(), hooked.push_hook()] {
            assert_eq!(done.code, Some(2), "{config}: {}", done.said());
            let on_one_line = done.said().split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(on_one_line.contains("not known to be clean"), "{config}: {on_one_line}");
        }
    }
}
