//! Tests for the global install tree check.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use saw_detect::matchers::{MatchedFinding, Matcher, MatcherError, Target};
use saw_detect::signatures::{Signature, Signatures};
use saw_domains::host::global_install_tree::{GlobalTreeParts, global_install_tree_outcome, global_module_roots};
use saw_domains::host::host_artifacts::HostFacts;
use saw_domains::host::models::BLOCKED_ID;
use saw_domains::host::outcome::CheckState;
use saw_platform::env::Environment;
use saw_platform::sandbox::Isolated;

/// A package audit that cannot read the tree it is aimed at.
struct Unscannable;

impl Matcher for Unscannable {
    fn handles(&self) -> &'static str {
        "installed-package-audit"
    }
    fn partitionable(&self) -> bool {
        false
    }
    fn scan(&self, _target: &dyn Target, _signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        Err(MatcherError::Unscannable("a manifest could not be read".into()))
    }
}

fn host_in(isolated: &Isolated, variables: &[(&str, String)]) -> HostFacts {
    let mut environment: BTreeMap<String, String> = variables.iter().map(|(name, value)| ((*name).to_string(), value.clone())).collect();
    environment.insert("HOME".into(), isolated.root().join("home").display().to_string());
    HostFacts {
        home: isolated.root().join("home"),
        environment: Environment::from_variables(environment),
        temp_folder: isolated.root().join("tmp"),
        shared_temp_folder: isolated.root().join("shared-tmp"),
        other_shared_temp_folders: Vec::new(),
        posix_install_prefixes: vec![isolated.root().join("usr-local")],
        working_folder: isolated.root().to_path_buf(),
        host_name: None,
        user_name: None,
        windows: cfg!(windows),
    }
}

fn made(isolated: &Isolated, relative: &str) -> PathBuf {
    let folder = isolated.path(relative).expect("a path in the sandbox");
    fs::create_dir_all(&folder).expect("a folder");
    folder
}

fn inside<'a>(isolated: &'a Isolated) -> impl Fn(&Path) -> bool + 'a {
    move |location: &Path| !location.starts_with(isolated.root())
}

#[test]
fn every_version_a_node_manager_keeps_is_read_in_the_order_of_its_name() {
    let isolated = Isolated::new("global-tree-versions").expect("sandbox");
    let newer = made(&isolated, "home/.nvm/versions/node/v24.13.1/lib/node_modules");
    let older = made(&isolated, "home/.nvm/versions/node/v20.0.0/lib/node_modules");
    let volta = made(&isolated, "home/.volta/tools/image/node/22.1.0/node_modules");
    let short = made(&isolated, "home/.fnm/node-versions/v1/installation/lib/node_modules");
    let long = made(&isolated, "home/.fnm/node-versions/v1.0/installation/lib/node_modules");
    let roots = global_module_roots(&host_in(&isolated, &[]), &inside(&isolated)).expect("roots");
    assert_eq!(roots, [older, newer, volta, short, long]);
}

#[test]
fn a_prefix_in_the_environment_or_npmrc_is_read_once_in_both_layouts() {
    let isolated = Isolated::new("global-tree-declared").expect("sandbox");
    let windows_layout = made(&isolated, "prefix/node_modules");
    let unix_layout = made(&isolated, "prefix/lib/node_modules");
    let prefix = isolated.root().join("prefix").display().to_string();
    fs::write(isolated.root().join("home/.npmrc"), "  prefix = ${WHERE}  \r\n").expect("npmrc");
    let host = host_in(&isolated, &[("npm_config_prefix", prefix.clone()), ("WHERE", prefix)]);
    assert_eq!(global_module_roots(&host, &inside(&isolated)).expect("roots"), [windows_layout, unix_layout]);
}

#[test]
fn a_relative_prefix_and_a_controlled_folder_are_not_read() {
    let isolated = Isolated::new("global-tree-refused").expect("sandbox");
    let controlled = made(&isolated, "held/lib/node_modules");
    made(&isolated, "home/relative/lib/node_modules");
    let held = isolated.root().join("held").display().to_string();
    let host = host_in(&isolated, &[("npm_config_prefix", "relative".into()), ("PREFIX", held)]);
    let everything_but = |location: &Path| location == controlled || !location.starts_with(isolated.root());
    assert!(global_module_roots(&host, &everything_but).expect("roots").is_empty());
}

#[test]
fn a_tree_the_audit_cannot_read_blocks_the_check_and_no_tree_leaves_it_clean() {
    let isolated = Isolated::new("global-tree-blocked").expect("sandbox");
    let signatures = Signatures::default();
    let held_by_us = inside(&isolated);
    let parts = GlobalTreeParts { audit: &Unscannable, signatures: &signatures, held_by_us: &held_by_us };
    let host = host_in(&isolated, &[]);
    assert_eq!(global_install_tree_outcome(&host, &parts).state, CheckState::CheckedClean);
    made(&isolated, "home/.nvm/versions/node/v1/lib/node_modules");
    let blocked = global_install_tree_outcome(&host, &parts);
    assert_eq!(blocked.state, CheckState::Blocked);
    assert_eq!(blocked.issues[0].id, BLOCKED_ID, "this check does not certify the start-up surface");
}
