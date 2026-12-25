//! The credential check's reading of a repository's own settings: a settings path that leads
//! through a per-process path, or a helper only an included file sets, is never read as clean.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use saw_domains::host::credentials::helpers::{github_helpers, github_helpers_in};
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

/// Run a question against a Linux host with the sandbox's environment and no system settings file.
fn with_host<T>(isolated: &Isolated, question: impl FnOnce(&CredentialHost) -> T) -> T {
    let mut variables = isolated.sandbox().env().os_variables().clone();
    variables.insert("GIT_CONFIG_SYSTEM".into(), "/dev/null".into());
    let env = Environment::from_os_variables(variables.clone());
    let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
    let git = Git::new(folders, variables);
    let host = CredentialHost { env: &env, system: HostSystem::Linux, stores: &NoStores, git: &git, seeded_repositories: Vec::new() };
    question(&host)
}

fn read_repository(isolated: &Isolated, repo: &Path) -> Option<Vec<saw_git::operator_settings::SettingEntry>> {
    with_host(isolated, |host| repository_entries(host, repo))
}

fn helper_values(entries: &[saw_git::operator_settings::SettingEntry]) -> Vec<String> {
    github_helpers_in(entries).0.into_iter().map(|(_, value)| value).collect()
}

/// Make a git directory git takes, holding the given settings. Takes the sandbox, its path below
/// the root as bytes, and the settings. Returns its path.
fn git_directory(isolated: &Isolated, name: &[u8], settings: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    let git_dir = isolated.root().join(std::ffi::OsStr::from_bytes(name));
    for folder in ["objects", "refs"] {
        fs::create_dir_all(git_dir.join(folder)).unwrap();
    }
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(git_dir.join("config"), settings).unwrap();
    git_dir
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

#[test]
#[cfg_attr(target_os = "macos", ignore = "the disk refuses names that are not UTF-8")]
fn a_gitfile_is_read_byte_for_byte_the_way_git_reads_it() {
    for (name, written) in [(&b"pointer/wt "[..], &b"gitdir: wt \n"[..]), (b"pointer/g\xff", b"gitdir: g\xff\n"), (b"pointer/ wt", b"gitdir:  wt")] {
        let isolated = Isolated::new("repo-gitfile-bytes").unwrap();
        git_directory(&isolated, name, EVIL_HELPER);
        let repo = isolated.root().join("pointer");
        fs::write(repo.join(".git"), written).unwrap();
        let entries = read_repository(&isolated, &repo).expect("the git directory git reads is read");
        assert_eq!(helper_values(&entries), vec!["!evil-helper"], "{:?}", String::from_utf8_lossy(written));
    }
}

#[test]
fn a_git_directory_git_would_not_take_is_unknown() {
    let isolated = Isolated::new("repo-not-git").unwrap();
    git_directory(&isolated, b"wt", EVIL_HELPER);
    for (name, written) in [("malformed", &b"gitdir:../wt\n"[..]), ("missing", b"gitdir: ../absent\n"), ("empty", b"gitdir: \n")] {
        let repo = isolated.folder(name).unwrap();
        fs::write(repo.join(".git"), written).unwrap();
        assert_eq!(read_repository(&isolated, &repo), None, "{name}");
    }
    let bare_folder = isolated.folder("bare-folder/.git").unwrap();
    fs::write(bare_folder.join("config"), EVIL_HELPER).unwrap();
    assert_eq!(read_repository(&isolated, bare_folder.parent().unwrap()), None);
}

#[test]
fn a_commondir_is_read_byte_for_byte_the_way_git_reads_it() {
    let isolated = Isolated::new("repo-commondir-bytes").unwrap();
    git_directory(&isolated, b"c2 ", EVIL_HELPER);
    let worktree_dir = isolated.folder("g").unwrap();
    fs::write(worktree_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(worktree_dir.join("commondir"), b"../c2 \n").unwrap();
    let repo = isolated.folder("worktree").unwrap();
    fs::write(repo.join(".git"), format!("gitdir: {}\n", worktree_dir.display())).unwrap();
    let entries = read_repository(&isolated, &repo).expect("the common directory git reads is read");
    assert_eq!(helper_values(&entries), vec!["!evil-helper"]);
    fs::write(worktree_dir.join("commondir"), b"../absent\n").unwrap();
    assert_eq!(read_repository(&isolated, &repo), None);
}

fn operator_reach(isolated: &Isolated) -> Option<(Vec<String>, bool)> {
    with_host(isolated, |host| github_helpers(host, false)).and_then(|places| places.into_iter().next()).map(|(helpers, unknown)| (helpers.into_iter().map(|(_, value)| value).collect(), unknown))
}

#[test]
fn an_operator_include_through_a_per_process_path_leaves_the_reach_unknown() {
    for target in ["/proc/self/cwd/planted", "/dev/fd/0"] {
        let isolated = Isolated::new("operator-include-per-process").unwrap();
        isolated.file("home/.gitconfig", format!("[include]\n\tpath = {target}\n").as_bytes()).unwrap();
        assert_eq!(operator_reach(&isolated), Some((Vec::new(), true)), "{target}");
    }
}

#[test]
fn an_operator_include_of_an_ordinary_file_is_followed_without_an_alarm() {
    let isolated = Isolated::new("operator-include-plain").unwrap();
    let included = isolated.file("elsewhere/helpers", b"[credential]\n\thelper = libsecret\n").unwrap();
    isolated.file("home/.gitconfig", format!("[include]\n\tpath = {}\n\tpath = ~/absent\n", included.display()).as_bytes()).unwrap();
    assert_eq!(operator_reach(&isolated), Some((vec!["libsecret".to_string()], false)));
}

#[test]
fn a_git_folder_with_a_head_that_is_not_canonical_is_unknown() {
    let sha1 = "a".repeat(40);
    for head in [format!(" {sha1}\n"), "ref:\x0brefs/heads/main\n".to_string(), format!("ref: {}refs/heads/main\n", " ".repeat(300))] {
        let isolated = Isolated::new("repo-passed-over").unwrap();
        git_directory(&isolated, b"parent/.git", EVIL_HELPER);
        let child = git_directory(&isolated, b"parent/child/.git", b"");
        fs::write(child.join("HEAD"), &head).unwrap();
        assert_eq!(read_repository(&isolated, child.parent().unwrap()), None, "{head:?}");
    }
}

#[test]
fn git_location_variables_in_the_environment_leave_the_reach_unknown() {
    for name in ["GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE", "GIT_OBJECT_DIRECTORY", "GIT_CONFIG"] {
        let isolated = Isolated::new("operator-git-location").unwrap();
        let mut variables = isolated.sandbox().env().os_variables().clone();
        variables.insert(name.into(), "/elsewhere".into());
        let env = Environment::from_os_variables(variables.clone());
        let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
        let git = Git::new(folders, variables);
        let host = CredentialHost { env: &env, system: HostSystem::Linux, stores: &NoStores, git: &git, seeded_repositories: Vec::new() };
        let places = github_helpers(&host, false).expect("the operator's settings are read");
        assert!(places.iter().all(|(_, unknown)| *unknown), "{name}");
    }
}

#[test]
fn a_repository_on_a_branch_with_a_non_ascii_or_long_name_is_read() {
    for branch in ["fix-\u{e9}".to_string(), "feat/\u{65e5}\u{672c}\u{8a9e}".to_string(), vec!["segment-".repeat(10); 4].join("/")] {
        let isolated = Isolated::new("repo-branch-name").unwrap();
        let git_dir = git_directory(&isolated, b"named/.git", EVIL_HELPER);
        fs::write(git_dir.join("HEAD"), format!("ref: refs/heads/{branch}\n")).unwrap();
        let entries = read_repository(&isolated, git_dir.parent().unwrap()).expect("a legal branch name is read");
        assert_eq!(helper_values(&entries), vec!["!evil-helper"], "{branch}");
    }
}
