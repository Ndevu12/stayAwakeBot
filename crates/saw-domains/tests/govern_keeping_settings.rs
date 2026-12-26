//! The kept-settings record keeps, declines and forgets a repository's git settings by its exact
//! name, and settings a checked update changes stay kept when the ones before them were.
#![cfg(unix)]

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use saw_domains::govern::keeping_settings::{decline, fingerprint_of, forget, is_kept, keep, keep_after_a_governed_change, kept_before};
use saw_domains::govern::kept_settings::record_path;
use saw_git::folder_guard::Fingerprint;
use saw_platform::env::Environment;
use saw_platform::sandbox::stores::Stores;
use saw_platform::sandbox::Isolated;
use saw_utils::json::reading::loads;

const SETTINGS: &str = "[core]\n\trepositoryformatversion = 0\n\tbare = false\n";
const FILTER: &str = "[filter \"crypt\"]\n\tclean = git-crypt clean\n";

/// Lay out a repository by hand, with the settings given, and return its top folder.
fn repository(isolated: &Isolated, settings: &str) -> PathBuf {
    let top = fs::canonicalize(isolated.folder("repo").unwrap()).unwrap();
    for folder in ["objects", "refs/heads", "hooks"] {
        fs::create_dir_all(top.join(".git").join(folder)).unwrap();
    }
    fs::write(top.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(top.join(".git/config"), settings).unwrap();
    top
}

/// Give the sandbox's environment with no system settings file.
fn without_system_settings(isolated: &Isolated) -> Environment {
    let mut variables = isolated.sandbox().env().variables().clone();
    variables.insert("GIT_CONFIG_SYSTEM".into(), "/dev/null".into());
    Environment::from_variables(variables)
}

fn read(environment: &Environment, folder: &Path) -> Fingerprint {
    fingerprint_of(environment, folder).unwrap().expect("a repository")
}

fn record_text(environment: &Environment) -> String {
    fs::read_to_string(record_path(&Stores::new(environment))).unwrap_or_default()
}

#[test]
fn settings_are_declined_kept_and_forgotten_in_the_record() {
    let isolated = Isolated::new("keeping-settings-record").unwrap();
    let environment = without_system_settings(&isolated);
    let top = repository(&isolated, &format!("{SETTINGS}{FILTER}"));
    let found = read(&environment, &top);
    assert!(!found.is_empty() && !is_kept(&environment, &found));
    assert!(decline(&environment, &found));
    let record = loads(&record_text(&environment)).unwrap();
    let key = found.repository.to_str().unwrap();
    assert_eq!(record.get("declined").and_then(|table| table.get(key)).and_then(|digest| digest.as_text().map(String::from)), Some(found.digest()));
    assert!(!is_kept(&environment, &found));
    assert!(keep(&environment, &found) && is_kept(&environment, &found));
    let record = loads(&record_text(&environment)).unwrap();
    assert_eq!(record.get("declined").and_then(|table| table.get(key)), None, "keeping did not clear the no");
    assert_eq!(record.get("version").map(|version| version.display_text()), Some("1".to_string()));
    assert!(forget(&environment, &found.repository) && !is_kept(&environment, &found));
    assert!(!forget(&environment, &found.repository), "forgot settings it was not keeping");
}

#[test]
fn a_repository_whose_name_is_not_utf8_is_kept_by_its_bytes() {
    let isolated = Isolated::new("keeping-settings-bytes").unwrap();
    let environment = without_system_settings(&isolated);
    let named = |name: &[u8]| Fingerprint {
        repository: PathBuf::from(OsStr::from_bytes(name)),
        folder: PathBuf::from("/nowhere"),
        entries: vec![vec!["setting".into(), "local".into(), "core.fsmonitor".into(), "/bin/true".into()]],
        covers_the_hooks_git_runs: true,
    };
    assert!(keep(&environment, &named(b"/nowhere/caf\xe9/.git")));
    assert!(record_text(&environment).contains("caf\\udce9"), "{}", record_text(&environment));
    assert!(is_kept(&environment, &named(b"/nowhere/caf\xe9/.git")));
    assert!(!is_kept(&environment, &named("/nowhere/caf\u{fffd}/.git".as_bytes())));
    assert!(!is_kept(&environment, &named(b"/nowhere/caf\xe8/.git")));
}

#[test]
fn settings_a_checked_update_changes_stay_kept_and_emptied_ones_are_forgotten() {
    let isolated = Isolated::new("keeping-settings-update").unwrap();
    let environment = without_system_settings(&isolated);
    let top = repository(&isolated, SETTINGS);
    fs::write(top.join(".git/hooks/pre-commit"), "#!/bin/sh\nexit 0\n").unwrap();
    assert_eq!(kept_before(&environment, &top), None, "settings no one kept were kept before");
    assert!(keep(&environment, &read(&environment, &top)));
    let before = kept_before(&environment, &top).expect("the kept settings");
    assert!(!keep_after_a_governed_change(&environment, &top, Some(&before)), "unchanged settings changed the record");
    assert!(!keep_after_a_governed_change(&environment, &top, None), "settings not kept before were kept");
    fs::write(top.join(".git/hooks/pre-commit"), "#!/bin/sh\necho changed\n").unwrap();
    assert!(!is_kept(&environment, &read(&environment, &top)));
    assert!(keep_after_a_governed_change(&environment, &top, Some(&before)));
    assert!(is_kept(&environment, &read(&environment, &top)));
    let changed = kept_before(&environment, &top).expect("the settings kept after the update");
    fs::remove_file(top.join(".git/hooks/pre-commit")).unwrap();
    let left = read(&environment, &top);
    assert!(left.is_empty(), "{left:?}");
    assert!(keep_after_a_governed_change(&environment, &top, Some(&changed)));
    assert!(!forget(&environment, &changed.repository), "emptied settings were still kept");
}
