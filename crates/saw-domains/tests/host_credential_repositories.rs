//! The credential check's reading of a repository's own settings: a settings path that leads
//! through a per-process path, or a helper only an included file sets, is never read as clean.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use saw_domains::host::credentials::helpers::github_helpers_in;
use saw_domains::host::credentials::settings::repository_entries;
use saw_domains::host::credentials::{CredentialHost, HostSystem};
use saw_git::{Folders, Git};
use saw_platform::credential_stores::{CredentialStoreQuestions, StoreAnswer};
use saw_platform::env::Environment;
use saw_platform::sandbox::Isolated;

const EVIL_HELPER: &[u8] = b"[credential]\n\thelper = !evil-helper\n";

/// Stores that give no answer: these tests read settings only.
struct NoStores;

impl CredentialStoreQuestions for NoStores {
    fn keychain_exit(&self, _args: &[&str]) -> Option<Option<i32>> {
        None
    }

    fn session_bus(&self, _args: &[&str]) -> Option<StoreAnswer> {
        None
    }

    fn credential_manager_targets(&self) -> Option<StoreAnswer> {
        None
    }

    fn file_mentions(&self, _path: &Path, _text: &str, _windows: bool) -> Option<Option<i32>> {
        None
    }

    fn process_command_name(&self, _pid: &str) -> Option<Vec<u8>> {
        None
    }
}

fn read_repository(isolated: &Isolated, repo: &Path) -> Option<Vec<saw_git::operator_settings::SettingEntry>> {
    let variables = isolated.sandbox().env().variables().clone();
    let env = Environment::from_variables(variables.clone());
    let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
    let git = Git::new(folders, variables);
    let host = CredentialHost { env: &env, system: HostSystem::Linux, stores: &NoStores, git: &git, seeded_repositories: Vec::new() };
    repository_entries(&host, repo)
}

fn repository(isolated: &Isolated, name: &str) -> PathBuf {
    let repo = isolated.folder(name).unwrap();
    for folder in ["objects", "refs"] {
        fs::create_dir_all(repo.join(".git").join(folder)).unwrap();
    }
    fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    repo
}

#[test]
fn a_git_directory_named_through_the_process_folder_is_unknown() {
    let isolated = Isolated::new("repo-gitdir-proc").unwrap();
    let repo = isolated.folder("pointer").unwrap();
    fs::write(repo.join(".git"), "gitdir: /proc/self/cwd/g\n").unwrap();
    assert_eq!(read_repository(&isolated, &repo), None);
}

#[test]
fn a_settings_file_linked_through_the_process_folder_or_a_descriptor_is_unknown() {
    let isolated = Isolated::new("repo-config-proc").unwrap();
    for (name, target) in [("cwd", "/proc/self/cwd/cfg"), ("fd", "/dev/fd/0")] {
        let repo = repository(&isolated, name);
        symlink(target, repo.join(".git/config")).unwrap();
        assert_eq!(read_repository(&isolated, &repo), None, "{target}");
    }
}

#[test]
fn a_settings_file_linked_to_an_ordinary_file_is_read_at_that_file() {
    let isolated = Isolated::new("repo-config-link").unwrap();
    let repo = repository(&isolated, "linked");
    let target = isolated.file("elsewhere/cfg", EVIL_HELPER).unwrap();
    symlink(&target, repo.join(".git/config")).unwrap();
    let entries = read_repository(&isolated, &repo).expect("an ordinary link is read");
    let (helpers, reach_unknown) = github_helpers_in(&entries);
    assert_eq!(helpers.iter().map(|(_, value)| value.as_str()).collect::<Vec<_>>(), vec!["!evil-helper"]);
    assert!(!reach_unknown);
}

#[test]
fn a_helper_only_an_included_file_sets_leaves_the_reach_unknown() {
    let isolated = Isolated::new("repo-include").unwrap();
    let repo = repository(&isolated, "included");
    fs::write(repo.join(".git/config"), "[include]\n\tpath = extra\n").unwrap();
    fs::write(repo.join(".git/extra"), EVIL_HELPER).unwrap();
    let entries = read_repository(&isolated, &repo).expect("the shared settings are read");
    let (helpers, reach_unknown) = github_helpers_in(&entries);
    assert!(helpers.is_empty());
    assert!(reach_unknown, "a helper set only in an included file read as no helper");
}
