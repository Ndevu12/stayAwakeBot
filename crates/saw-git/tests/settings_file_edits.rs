//! One value or every value of a setting is taken out of a settings file, the operator's own settings
//! files are named, a required filter is told, and every view of a repository is named.
#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};

use saw_git::exec_surface::{repository_settings, repository_views};
use saw_git::operator_scopes::operator_settings_files;
use saw_git::repository_queries::filter_may_be_required;
use saw_git::settings_file_edits::{remove_setting, remove_setting_value};
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

mod support;

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

fn new_repo(isolated: &Isolated, git: &Git) -> PathBuf {
    let repo = isolated.folder("repo").unwrap();
    support::fixture_git(&git.inherited, &repo, &["init", "-q", "-b", "main"], &[]);
    repo
}

fn settings(git: &Git, file: &Path) -> Vec<(String, Option<String>)> {
    saw_git::exec_surface::list_config_file(git, file).unwrap()
}

#[test]
fn one_value_goes_and_the_others_stay() {
    let isolated = Isolated::new("settings-value").unwrap();
    let git = git_in(&isolated);
    let file = isolated.file("work/settings", b"[credential]\n\thelper = store\n\thelper = !run me\n\thelper = cache\n").unwrap();
    assert!(remove_setting_value(&git, &file, "credential.helper", "!run me"));
    let left: Vec<Option<String>> = settings(&git, &file).into_iter().map(|(_, value)| value).collect();
    assert_eq!(left, vec![Some("store".to_string()), Some("cache".to_string())]);
    assert!(!remove_setting_value(&git, &file, "credential.helper", "!run me"), "a value no longer there is not taken out");
}

#[test]
fn every_value_of_a_key_goes() {
    let isolated = Isolated::new("settings-key").unwrap();
    let git = git_in(&isolated);
    let file = isolated.file("work/settings", b"[hook \"sync\"]\n\tevent = a\n\tevent = b\n\tcommand = run\n").unwrap();
    assert!(remove_setting(&git, &file, "hook.sync.event"));
    assert_eq!(settings(&git, &file), vec![("hook.sync.command".to_string(), Some("run".to_string()))]);
}

#[test]
fn the_operators_own_settings_files_are_named() {
    let isolated = Isolated::new("settings-operator").unwrap();
    let git = git_in(&isolated);
    let files = operator_settings_files(&git).unwrap();
    assert!(files.iter().all(|file| file.is_absolute()), "{files:?}");
}

#[test]
fn a_required_filter_is_told_and_an_unset_one_is_not() {
    let isolated = Isolated::new("settings-filter").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    assert!(!filter_may_be_required(&git, &repo, "x"));
    let mut config = fs::read_to_string(repo.join(".git/config")).unwrap();
    config.push_str("[filter \"x\"]\n\trequired = true\n");
    fs::write(repo.join(".git/config"), config).unwrap();
    assert!(filter_may_be_required(&git, &repo, "x"));
}

#[test]
fn every_view_of_a_repository_is_named_with_the_files_git_reads_there() {
    let isolated = Isolated::new("settings-views").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    support::fixture_git(&git.inherited, &repo, &["commit", "-q", "--allow-empty", "-m", "start"], &[]);
    let linked = isolated.path("linked").unwrap();
    support::fixture_git(&git.inherited, &repo, &["worktree", "add", "-q", linked.to_str().unwrap()], &[]);
    let views = repository_views(&git, None, &repo);
    assert_eq!(views, vec![repo.clone(), linked.clone()]);
    let read = repository_settings(&git, None, &repo).unwrap();
    assert!(read.files.iter().any(|file| file.ends_with(".git/config")), "{read:?}");
    assert!(repository_views(&git, None, &isolated.folder("plain").unwrap()).is_empty());
}
