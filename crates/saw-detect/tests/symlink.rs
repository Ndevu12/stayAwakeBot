//! The symlink matcher's path rules: write sinks, git's own folders and stored-link walks.

use std::collections::BTreeMap;

use saw_detect::matchers::symlink::{landings, normalised};
use saw_detect::write_sinks::{control_exec_sink, sink_label};

#[test]
fn a_link_into_a_system_unit_folder_names_startup() {
    assert_eq!(sink_label("x", "/etc/systemd/system/evil.service"), Ok(Some("startup/persistence")));
    assert_eq!(sink_label("x", "/etc/systemd/systemx"), Ok(None));
    assert_eq!(sink_label("../../.SSH/id", "/repo/x"), Ok(Some("SSH keys/config (~/.ssh)")));
}

#[test]
fn git_runs_code_from_hooks_settings_and_nested_control_folders() {
    assert!(control_exec_sink("/r/.git", &[]));
    assert!(control_exec_sink("/r/.GIT/Hooks/pre-commit", &[]));
    assert!(control_exec_sink("/r/.git/config", &[]));
    assert!(!control_exec_sink("/r/.git/config/x", &[]));
    assert!(control_exec_sink("/r/.git/modules/a/b", &[]));
    assert!(!control_exec_sink("/r/.git/objects", &[]));
    assert!(control_exec_sink("/elsewhere/hooks/x", &["/elsewhere/hooks".to_string()]));
    assert!(!control_exec_sink("/elsewhere/hooksx", &["/elsewhere/hooks".to_string()]));
}

#[test]
fn paths_normalise_as_posix_paths_do() {
    assert_eq!(normalised(""), ".");
    assert_eq!(normalised("//a/../b/./c/"), "//b/c");
    assert_eq!(normalised("///a/.."), "/");
    assert_eq!(normalised("../a/../../b"), "../../b");
}

#[test]
fn a_stored_link_follows_the_links_beside_it() {
    let stored: BTreeMap<String, Vec<String>> =
        [("c/x", "y"), ("c/y", "../../.bashrc")].into_iter().map(|(path, target)| (path.to_string(), vec![target.to_string()])).collect();
    let landed: Vec<(String, bool)> = landings("c/x", "y", &stored).into_iter().collect();
    assert_eq!(landed, vec![("/.bashrc".to_string(), true)]);
}
