//! Tests for the operator's global and system settings files as `git var` names them, and for the
//! operator's settings git reads under the operator's own environment.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use saw_git::operator_scopes::{scope_files, scope_files_read_alike, there_but_unreadable};
use saw_git::operator_settings::operator_settings;
use saw_git::calls::{OPERATOR_SETTINGS, registered_call};
use saw_git::{Context, Folders, Git, GitError, Request};
use saw_platform::sandbox::Isolated;

const HELPER: &[u8] = b"[credential]\n\thelper = store\n";

/// Give a git with the sandbox's environment and no system settings file, then the `added` variables.
fn git_with(isolated: &Isolated, added: &[(&str, &str)]) -> Git {
    let mut variables: BTreeMap<OsString, OsString> = isolated.sandbox().env().os_variables().clone();
    variables.insert("GIT_CONFIG_SYSTEM".into(), "/dev/null".into());
    for (name, value) in added {
        variables.insert(name.into(), value.into());
    }
    let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
    Git::new(folders, variables)
}

fn helpers(git: &Git) -> Option<(usize, usize)> {
    operator_settings(git, "credential").map(|settings| (settings.files.len(), settings.environment.len()))
}

#[test]
fn a_path_with_nothing_there_is_not_unreadable() {
    let isolated = Isolated::new("scopes-absent").unwrap();
    assert!(!there_but_unreadable(&isolated.root().join("absent")));
    assert!(!there_but_unreadable(&isolated.root().join("absent").join("below")));
    assert!(there_but_unreadable(&isolated.folder("a-folder").unwrap()));
    assert!(there_but_unreadable(&isolated.pipe("a-pipe").unwrap()));
    assert!(!there_but_unreadable(Path::new("/dev/null")));
}

#[test]
fn git_names_the_global_and_system_files_its_variables_choose() {
    let isolated = Isolated::new("scopes-named").unwrap();
    let named = scope_files(&git_with(&isolated, &[("GIT_CONFIG_GLOBAL", "/g/config"), ("GIT_CONFIG_SYSTEM", "/s/config")]));
    assert_eq!(named, Some(vec![PathBuf::from("/s/config"), PathBuf::from("/g/config")]));
    let quiet = scope_files(&git_with(&isolated, &[("GIT_CONFIG_GLOBAL", "/dev/null"), ("GIT_CONFIG_NOSYSTEM", "1")]));
    assert_eq!(quiet, Some(Vec::new()));
    let home = isolated.sandbox().env().home();
    let own = scope_files(&git_with(&isolated, &[("GIT_CONFIG_SYSTEM", "")])).unwrap();
    assert!(own.contains(&home.join(".gitconfig")), "{own:?}");
}

#[test]
fn a_home_or_settings_path_git_var_would_print_changed_is_not_named() {
    for (name, value) in [("HOME", "/a/../b"), ("XDG_CONFIG_HOME", "/x/.."), ("GIT_CONFIG_GLOBAL", "/g\n/h"), ("GIT_CONFIG_SYSTEM", "/s/../t")] {
        let isolated = Isolated::new("scopes-changed").unwrap();
        assert_eq!(scope_files(&git_with(&isolated, &[(name, value)])), None, "{name}={value:?}");
    }
}

#[test]
fn git_var_answers_only_the_two_settings_file_names() {
    let isolated = Isolated::new("scopes-var-names").unwrap();
    let git = git_with(&isolated, &[]);
    let asked = |context: Context, args: &[&str]| {
        registered_call(context, &args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>()).and_then(|call| git.run(&Request::new(None, call)))
    };
    for args in [&["var", "GIT_EDITOR"][..], &["var", "-l"], &["var", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"], &["var"]] {
        assert!(matches!(asked(Context::OperatorConfig, args), Err(GitError::Refused(_))), "{args:?}");
    }
    assert!(matches!(asked(Context::Untrusted, &["var", "GIT_CONFIG_GLOBAL"]), Err(GitError::Refused(_))));
    for args in [&["--exec-path=/e", "var", "GIT_CONFIG_GLOBAL"][..], &["-p", "var", "GIT_CONFIG_SYSTEM"], &["-c", "a.b=c", "var", "GIT_CONFIG_GLOBAL"]] {
        assert!(matches!(asked(Context::OperatorConfig, args), Err(GitError::Refused(_))), "{args:?}");
    }
    assert!(asked(Context::OperatorConfig, &["var", "GIT_CONFIG_GLOBAL"]).is_ok());
}

#[test]
fn the_operator_s_settings_read_takes_no_settings_file() {
    let isolated = Isolated::new("scopes-read-file").unwrap();
    let file = isolated.file("named.cfg", HELPER).unwrap();
    let git = git_with(&isolated, &[]);
    let mut request = Request::new(None, OPERATOR_SETTINGS.with(&["credential"]));
    request.settings_file = Some(&file);
    assert!(matches!(git.run(&request), Err(GitError::Refused(_))));
}

#[test]
fn a_readable_home_settings_file_gives_its_entries_and_is_read_alike() {
    let isolated = Isolated::new("scopes-readable").unwrap();
    isolated.file("home/.gitconfig", HELPER).unwrap();
    let git = git_with(&isolated, &[]);
    assert_eq!(helpers(&git), Some((1, 0)));
    assert!(scope_files_read_alike(&git));
}

#[test]
fn a_home_settings_file_without_read_permission_counts_as_unknown() {
    if saw_platform::account::user_id() == 0 {
        eprintln!("skipped a_home_settings_file_without_read_permission_counts_as_unknown: root reads a mode-000 file");
        return;
    }
    let isolated = Isolated::new("scopes-locked").unwrap();
    let file = isolated.file("home/.gitconfig", HELPER).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
    let alike = scope_files_read_alike(&git_with(&isolated, &[]));
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(!alike, "an unreadable home settings file read as empty");
}

#[test]
fn a_relative_or_per_process_settings_path_or_a_folder_counts_as_unknown() {
    let added = [("HOME", "rel"), ("GIT_CONFIG_GLOBAL", "rel/g"), ("XDG_CONFIG_HOME", "rel"), ("GIT_CONFIG_SYSTEM", "/proc/self/cwd/s")];
    for (name, value) in added {
        let isolated = Isolated::new("scopes-relative").unwrap();
        assert!(!scope_files_read_alike(&git_with(&isolated, &[(name, value)])), "{name}={value}");
    }
    let isolated = Isolated::new("scopes-xdg-folder").unwrap();
    isolated.folder("home/.config/git/config").unwrap();
    assert!(!scope_files_read_alike(&git_with(&isolated, &[])));
}

#[test]
fn the_null_device_as_the_global_or_system_settings_gives_the_real_answer() {
    let isolated = Isolated::new("scopes-null").unwrap();
    isolated.file("home/.gitconfig", HELPER).unwrap();
    let git = git_with(&isolated, &[("GIT_CONFIG_SYSTEM", "/dev/null")]);
    assert_eq!(helpers(&git), Some((1, 0)));
    assert!(scope_files_read_alike(&git));
    assert_eq!(helpers(&git_with(&isolated, &[("GIT_CONFIG_SYSTEM", "/dev/null"), ("GIT_CONFIG_GLOBAL", "/dev/null")])), Some((0, 0)));
}

#[test]
fn the_settings_the_environment_gives_are_read_by_git_itself() {
    let isolated = Isolated::new("scopes-environment").unwrap();
    let parameters = git_with(&isolated, &[("GIT_CONFIG_PARAMETERS", "'credential.https://github.com/a=b.helper'='store'")]);
    let read = operator_settings(&parameters, "credential").unwrap();
    assert_eq!(read.environment.iter().map(|entry| entry.key.as_str()).collect::<Vec<_>>(), ["credential.https://github.com/a=b.helper"]);
    assert_eq!(read.environment[0].origin, "command line:");
    let counted = [("GIT_CONFIG_COUNT", "1"), ("GIT_CONFIG_KEY_0", "Credential.Helper"), ("GIT_CONFIG_VALUE_0", "store")];
    assert_eq!(helpers(&git_with(&isolated, &counted)), Some((0, 1)));
    for refused in [&[("GIT_CONFIG_PARAMETERS", "'unclosed")][..], &[("GIT_CONFIG_COUNT", "2"), ("GIT_CONFIG_KEY_0", "a.b"), ("GIT_CONFIG_VALUE_0", "c")]] {
        assert_eq!(helpers(&git_with(&isolated, refused)), None, "{refused:?}");
    }
}

#[test]
fn the_settings_file_the_config_command_alone_reads_is_not_carried() {
    let isolated = Isolated::new("scopes-git-config").unwrap();
    let file = isolated.file("legacy.cfg", HELPER).unwrap();
    assert_eq!(helpers(&git_with(&isolated, &[("GIT_CONFIG", file.to_str().unwrap())])), Some((0, 0)));
}
