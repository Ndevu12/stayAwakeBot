//! The credential check reads the environment, the operator's includes and the helpers they name
//! the way git reads them, and settings it cannot read exactly leave HTTPS use unknown, never unused.

#![cfg(unix)]

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::symlink;
use std::path::Path;

use saw_domains::host::credentials::helpers::{https_token_status, runs_a_helper_that_reads_no_store};
use saw_domains::host::credentials::stores::detect_cached_credential;
use saw_domains::host::credentials::{CredentialHost, HostSystem, KeychainStore};
use saw_git::{Folders, Git};
use saw_platform::credential_stores::{CredentialStoreQuestions, StoreAnswer};
use saw_platform::env::Environment;
use saw_platform::sandbox::Isolated;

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

/// Run a question against a Linux host whose environment holds the given entries in order, a name
/// given twice kept twice. Takes the sandbox, the entries and the question. Returns its answer.
fn with_host<T>(isolated: &Isolated, given: Vec<(OsString, OsString)>, question: impl FnOnce(&CredentialHost) -> T) -> T {
    let env = Environment::from_os_variables(given);
    let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
    let git = Git::new(folders, env.os_variables().clone());
    let host = CredentialHost { env: &env, system: HostSystem::Linux, stores: &NoStores, git: &git, seeded_repositories: Vec::new() };
    question(&host)
}

/// Give the sandbox's environment with no system settings file.
fn sandbox_entries(isolated: &Isolated) -> Vec<(OsString, OsString)> {
    let mut entries: Vec<(OsString, OsString)> = isolated.sandbox().env().os_variables().clone().into_iter().collect();
    entries.push(("GIT_CONFIG_SYSTEM".into(), "/dev/null".into()));
    entries
}

fn secret_store_use(host: &CredentialHost) -> Option<bool> {
    https_token_status(host, &KeychainStore::of(HostSystem::Linux).unwrap())
}

/// Whether the check says git reads the Linux secret store's github.com token.
fn https_use(isolated: &Isolated, added: &[(&str, &[u8])]) -> Option<bool> {
    let mut given = sandbox_entries(isolated);
    given.extend(added.iter().map(|(name, value)| (OsString::from(name), OsString::from_vec(value.to_vec()))));
    with_host(isolated, given, secret_store_use)
}

fn https_use_with(added: &[(&str, &[u8])]) -> Option<bool> {
    https_use(&Isolated::new("credential-environment").unwrap(), added)
}

fn counted_helper(value: &[u8]) -> Option<bool> {
    https_use_with(&[("GIT_CONFIG_COUNT", b"1"), ("GIT_CONFIG_KEY_0", b"credential.helper"), ("GIT_CONFIG_VALUE_0", value)])
}

#[test]
fn git_s_own_store_helper_reads_no_store_and_a_secret_store_helper_reads_it() {
    assert_eq!(counted_helper(b"store"), Some(false));
    assert_eq!(counted_helper(b"cache --timeout=60"), Some(false));
    assert_eq!(counted_helper(b"libsecret"), Some(true));
    assert_eq!(https_use_with(&[("GIT_CONFIG_PARAMETERS", b"'credential.helper'='store'")]), Some(false));
}

#[test]
fn a_parameter_key_holding_an_equals_sign_is_read_whole() {
    let isolated = Isolated::new("credential-parameters-equals").unwrap();
    let evil = isolated.file("evil.cfg", b"[credential]\n\thelper = libsecret\n").unwrap();
    let include = [b"'includeIf.gitdir:/[!=]*/**.path'='", evil.as_os_str().as_bytes(), b"'"].concat();
    assert_eq!(https_use(&isolated, &[("GIT_CONFIG_PARAMETERS", &include)]), None);
    assert_eq!(https_use(&isolated, &[("GIT_CONFIG_PARAMETERS", b"'credential.https://github.com/a=b.helper'='libsecret'")]), Some(true));
}

#[test]
fn environment_settings_git_refuses_or_that_are_not_text_leave_https_use_unknown() {
    for parameters in [&b"'credential.helper'='lib\xffsecret' 'credential.helper'='store'"[..], b"'credential.\xff.helper'='store'", b"'unclosed"] {
        assert_eq!(https_use_with(&[("GIT_CONFIG_PARAMETERS", parameters)]), None, "{parameters:?}");
    }
    for count in [&b"1\xff"[..], b"1 ", b"-1"] {
        let answer = https_use_with(&[("GIT_CONFIG_COUNT", count), ("GIT_CONFIG_KEY_0", b"credential.helper"), ("GIT_CONFIG_VALUE_0", b"store")]);
        assert_eq!(answer, None, "{count:?}");
    }
    assert_eq!(https_use_with(&[("GIT_DIR", b"/elsewhere\xff")]), None);
}

#[test]
fn a_variable_that_changes_git_s_settings_given_twice_leaves_https_use_unknown() {
    let twice: &[&[(&str, &[u8])]] = &[
        &[("GIT_CONFIG_COUNT", b"1"), ("GIT_CONFIG_KEY_0", b"credential.helper"), ("GIT_CONFIG_VALUE_0", b"libsecret"), ("GIT_CONFIG_VALUE_0", b"cache")],
        &[("GIT_CONFIG_COUNT", b"1"), ("GIT_CONFIG_KEY_0", b"credential.helper"), ("GIT_CONFIG_VALUE_0", b"cache"), ("GIT_CONFIG_VALUE_0", b"libsecret")],
        &[("GIT_CONFIG_PARAMETERS", b"'credential.helper'='libsecret'"), ("GIT_CONFIG_PARAMETERS", b"")],
        &[("GIT_CONFIG_COUNT", b"1"), ("GIT_CONFIG_COUNT", b"0"), ("GIT_CONFIG_KEY_0", b"credential.helper"), ("GIT_CONFIG_VALUE_0", b"libsecret")],
        &[("GIT_CONFIG_GLOBAL", b"/elsewhere/gitconfig"), ("GIT_CONFIG_GLOBAL", b"/dev/null")],
        // The sandbox sets XDG_CONFIG_HOME already: this is its second entry.
        &[("XDG_CONFIG_HOME", b"/elsewhere")],
    ];
    for added in twice {
        assert_eq!(https_use_with(added), None, "{added:?}");
    }
}

#[test]
fn a_helper_git_runs_as_a_program_or_shell_command_is_not_git_s_own_store() {
    for value in [
        &b"/opt/anything/store"[..], b"sub/store", b"Store", b" store", b"store\nevil", b"store $(evil)", b"store `evil`",
        b"store;evil", b"store|evil", b"store \"$(evil)\"", b"store\revil", b"!store",
    ] {
        assert_eq!(counted_helper(value), None, "{value:?}");
    }
}

#[test]
fn only_git_s_own_store_or_cache_with_plain_arguments_reads_no_store() {
    for value in ["store", "cache", "store --file=~/.creds", "cache\t--timeout=900 --socket=/run/x"] {
        assert!(runs_a_helper_that_reads_no_store(value), "{value}");
    }
    for value in ["/usr/lib/git-core/git-credential-store", "git-credential-store", "stores", "store;x", "store 'x'", "store\\", "store *"] {
        assert!(!runs_a_helper_that_reads_no_store(value), "{value}");
    }
}

/// Write settings that include a file through a folder linked to the working folder.
fn include_through_process_folder(isolated: &Isolated, name: &[u8]) {
    let links = isolated.folder("links").unwrap();
    let link = links.join(OsStr::from_bytes(name));
    symlink("/proc/self/cwd", &link).unwrap();
    let settings = [b"[include]\n\tpath = \"", link.join("planted.cfg").as_os_str().as_bytes(), b"\"\n"].concat();
    isolated.file("home/.gitconfig", &settings).unwrap();
}

#[test]
#[cfg_attr(target_os = "macos", ignore = "the disk refuses names that are not UTF-8")]
fn an_operator_include_whose_path_is_not_text_leaves_https_use_unknown() {
    for name in [&b"p\xff"[..], b"a\rb"] {
        let isolated = Isolated::new("operator-include-bytes").unwrap();
        include_through_process_folder(&isolated, name);
        assert_eq!(https_use(&isolated, &[]), None, "{name:?}");
    }
}

#[test]
#[cfg_attr(target_os = "macos", ignore = "the disk refuses names that are not UTF-8")]
fn an_operator_include_under_a_home_that_is_not_text_is_followed_exactly() {
    let isolated = Isolated::new("operator-home-bytes").unwrap();
    let home = isolated.root().join(OsStr::from_bytes(b"h\xfe"));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(home.join(".gitconfig"), "[include]\n\tpath = ~/helpers.cfg\n").unwrap();
    std::fs::write(home.join("helpers.cfg"), "[credential]\n\thelper = store\n").unwrap();
    let mut given = sandbox_entries(&isolated);
    given.retain(|(name, _)| name != "HOME");
    given.push(("HOME".into(), home.into_os_string()));
    assert_eq!(with_host(&isolated, given, secret_store_use), Some(false));
}

#[test]
#[cfg_attr(target_os = "macos", ignore = "the disk refuses names that are not UTF-8")]
fn a_secret_store_kept_under_a_data_folder_that_is_not_text_is_unread_not_absent() {
    let isolated = Isolated::new("secret-store-data-bytes").unwrap();
    let data = isolated.root().join(OsStr::from_bytes(b"data\xff"));
    std::fs::create_dir_all(data.join("keyrings")).unwrap();
    std::fs::write(data.join("keyrings").join("login.keyring"), "").unwrap();
    let mut given = sandbox_entries(&isolated);
    given.push(("XDG_DATA_HOME".into(), data.into_os_string()));
    assert_eq!(with_host(&isolated, given, |host| detect_cached_credential(host).map(|(_, present)| present)), Some(None));
}

#[test]
fn a_conditional_include_of_any_kind_leaves_https_use_unknown() {
    for condition in ["gitdir:~/work/", "onbranch:main", "hasconfig:remote.*.url:https://github.com/**"] {
        let isolated = Isolated::new("operator-include-if").unwrap();
        let evil = isolated.file("evil.cfg", b"[credential]\n\thelper = libsecret\n").unwrap();
        let settings = [format!("[includeIf \"{condition}\"]\n\tpath = \"").as_bytes(), evil.as_os_str().as_bytes(), b"\"\n"].concat();
        isolated.file("home/.gitconfig", &settings).unwrap();
        assert_eq!(https_use(&isolated, &[]), None, "{condition}");
    }
}

#[test]
fn an_include_or_settings_file_reached_through_the_process_folder_leaves_https_use_unknown() {
    let isolated = Isolated::new("operator-include-process").unwrap();
    include_through_process_folder(&isolated, b"plain");
    assert_eq!(https_use(&isolated, &[]), None);
    let isolated = Isolated::new("operator-include-proc").unwrap();
    isolated.file("home/.gitconfig", b"[include]\n\tpath = /proc/self/cwd/planted.cfg\n").unwrap();
    assert_eq!(https_use(&isolated, &[]), None);
    let isolated = Isolated::new("operator-global-proc").unwrap();
    assert_eq!(https_use(&isolated, &[("GIT_CONFIG_GLOBAL", b"/proc/self/cwd/planted.cfg")]), None);
}

#[test]
fn a_home_that_climbs_out_of_a_linked_folder_leaves_https_use_unknown() {
    let isolated = Isolated::new("operator-home-climbs").unwrap();
    let links = isolated.folder("links").unwrap();
    symlink("/proc/self/cwd", links.join("here")).unwrap();
    let mut given = sandbox_entries(&isolated);
    given.retain(|(name, _)| name != "HOME" && name != "XDG_CONFIG_HOME");
    given.push(("HOME".into(), OsString::from_vec([links.join("here").as_os_str().as_bytes(), b"/.."].concat())));
    assert_eq!(with_host(&isolated, given, secret_store_use), None);
}

#[test]
fn a_helper_the_operator_s_settings_set_is_read_as_git_reads_it() {
    let isolated = Isolated::new("operator-helper-read").unwrap();
    isolated.file("home/.gitconfig", b"[credential \"https://github.com\"]\n\thelper = /usr/lib/git-core/git-credential-libsecret\n").unwrap();
    assert_eq!(https_use(&isolated, &[]), Some(true));
    let isolated = Isolated::new("operator-helper-store").unwrap();
    isolated.file("home/.gitconfig", b"[credential]\n\thelper = store\n").unwrap();
    assert_eq!(https_use(&isolated, &[]), Some(false));
}
