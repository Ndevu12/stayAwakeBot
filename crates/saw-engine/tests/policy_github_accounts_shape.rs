//! Tests that GitHub accounts a config names in a shape no listing can use are refused by name, and that a usable shape
//! lists each account.

use std::fs;

use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_platform::sandbox::Isolated;

/// Read the accounts a config with these contents gives.
fn accounts(name: &str, contents: &str) -> saw_engine::policy::GithubAccounts {
    let sandbox = Isolated::new(name).unwrap();
    let config = sandbox.root().join("saw.yml");
    fs::write(&config, contents).unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: sandbox.root(), acts_on: "the current repository", switches: Switches::default() };
    let resolution = resolve(&request);
    resolution.policy.unwrap_or_else(|| panic!("{contents}: {:?}", resolution.notices)).github_accounts().clone()
}

#[test]
fn accounts_of_a_shape_no_listing_can_use_name_the_setting() {
    for (at, (contents, setting)) in [
        ("targets:\n  github:\n    users: someone\n", "targets.github.users"),
        ("targets:\n  github:\n    users: [someone, 2]\n", "targets.github.users"),
        ("targets:\n  github:\n    orgs: 7\n", "targets.github.orgs"),
        ("targets:\n  github: [someone]\n", "targets.github"),
        ("targets: [someone]\n", "targets"),
    ]
    .into_iter()
    .enumerate()
    {
        let read = accounts(&format!("github-accounts-unusable-{at}"), contents);
        let said = read.unusable.unwrap_or_else(|| panic!("{contents}: no error"));
        assert!(said.starts_with(&format!("error: the config setting `{setting}` in '")) && said.ends_with("cannot be used. Correct it, or pass another with --config <path>."), "{setting}");
        assert!(read.users.is_empty() && read.orgs.is_empty(), "{contents}");
    }
}

#[test]
fn accounts_of_an_unusable_shape_keep_what_their_listings_include() {
    for (at, contents) in ["targets:\n  github:\n    users: someone\n", "targets:\n  github:\n    orgs: 7\n"].into_iter().enumerate() {
        let read = accounts(&format!("github-accounts-kept-{at}"), &format!("{contents}    include_forks: true\n    include_archived: true\n"));
        assert!(read.unusable.is_some(), "{contents}");
        assert_eq!((read.include_forks, read.include_archived), (true, true), "{contents}");
    }
}

#[test]
fn accounts_of_a_usable_shape_are_each_listed() {
    let read = accounts("github-accounts-usable", "targets:\n  github:\n    users: [one, two]\n    orgs: [an-org]\n    include_forks: true\n");
    assert_eq!((read.unusable, read.users, read.orgs, read.include_forks), (None, vec!["one".to_string(), "two".to_string()], vec!["an-org".to_string()], true));
    for (at, contents) in ["", "targets:\n  local: [x]\n", "targets:\n  github:\n    users: []\n"].into_iter().enumerate() {
        assert_eq!(accounts(&format!("github-accounts-none-{at}"), contents).unusable, None, "{contents}");
    }
}
