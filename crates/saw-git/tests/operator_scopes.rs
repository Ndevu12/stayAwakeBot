//! Tests for the operator's global and system settings files: one that is there but cannot be read
//! makes the operator's settings an unknown.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use saw_git::operator_scopes::{Scopes, git_turns_on, global_settings_files, operator_settings_files, system_settings_file, there_but_unreadable};

fn env(pairs: &[(&str, &str)]) -> BTreeMap<std::ffi::OsString, std::ffi::OsString> {
    pairs.iter().map(|(key, value)| (key.into(), value.into())).collect()
}

fn paths(named: &[&str]) -> Vec<PathBuf> {
    named.iter().map(PathBuf::from).collect()
}

#[test]
fn global_settings_are_the_xdg_file_and_the_home_file() {
    assert_eq!(global_settings_files(&env(&[("HOME", "/h")])), paths(&["/h/.config/git/config", "/h/.gitconfig"]));
    assert_eq!(global_settings_files(&env(&[("HOME", "/h"), ("XDG_CONFIG_HOME", "/x")])), paths(&["/x/git/config", "/h/.gitconfig"]));
    assert_eq!(global_settings_files(&env(&[("HOME", "/h"), ("XDG_CONFIG_HOME", "")])), paths(&["/h/.config/git/config", "/h/.gitconfig"]));
    assert_eq!(global_settings_files(&env(&[("HOME", "/h"), ("GIT_CONFIG_GLOBAL", "/g")])), paths(&["/g"]));
}

#[test]
fn global_settings_follow_git_on_an_empty_or_missing_home_and_an_empty_global_file() {
    assert_eq!(global_settings_files(&env(&[("HOME", "")])), paths(&["/.config/git/config", "/.gitconfig"]));
    assert_eq!(global_settings_files(&env(&[("HOME", "/h"), ("GIT_CONFIG_GLOBAL", "")])), paths(&[]));
    assert_eq!(global_settings_files(&env(&[("USERPROFILE", "/u")])), paths(&[]));
}

#[test]
fn relative_settings_paths_are_kept_relative() {
    let git = Path::new("/usr/bin/git");
    let given = env(&[("HOME", "/h"), ("XDG_CONFIG_HOME", "rel"), ("GIT_CONFIG_SYSTEM", "sys")]);
    assert_eq!(operator_settings_files(Scopes::Both, &given, git), paths(&["rel/git/config", "/h/.gitconfig", "sys"]));
    let named = env(&[("GIT_CONFIG_GLOBAL", "g"), ("GIT_CONFIG_NOSYSTEM", "1")]);
    assert_eq!(operator_settings_files(Scopes::Both, &named, git), paths(&["g"]));
}

#[test]
fn a_scope_option_takes_only_that_scope_and_system_ignores_nosystem() {
    let git = Path::new("/usr/bin/git");
    let given = env(&[("HOME", "/h"), ("GIT_CONFIG_NOSYSTEM", "1")]);
    let args = |extra: &str| vec!["config".to_string(), extra.to_string(), "--get-regexp".to_string(), "x".to_string()];
    assert_eq!(Scopes::of(&args("--global")), Scopes::Global);
    assert_eq!(Scopes::of(&args("--system")), Scopes::System);
    assert_eq!(Scopes::of(&args("-z")), Scopes::Both);
    assert_eq!(operator_settings_files(Scopes::Global, &given, git), paths(&["/h/.config/git/config", "/h/.gitconfig"]));
    assert_eq!(operator_settings_files(Scopes::System, &given, git), paths(&["/etc/gitconfig"]));
    assert_eq!(operator_settings_files(Scopes::Both, &given, git), paths(&["/h/.config/git/config", "/h/.gitconfig"]));
}

#[test]
fn the_system_settings_file_follows_gits_prefix_and_its_variables() {
    let git = Path::new("/usr/bin/git");
    assert_eq!(system_settings_file(&env(&[]), git, true), Some(PathBuf::from("/etc/gitconfig")));
    assert_eq!(system_settings_file(&env(&[]), Path::new("/opt/homebrew/bin/git"), true), Some(PathBuf::from("/opt/homebrew/etc/gitconfig")));
    assert_eq!(system_settings_file(&env(&[("GIT_CONFIG_SYSTEM", "/s")]), git, true), Some(PathBuf::from("/s")));
    assert_eq!(system_settings_file(&env(&[("GIT_CONFIG_SYSTEM", "")]), git, true), None);
    assert_eq!(system_settings_file(&env(&[("GIT_CONFIG_NOSYSTEM", "1")]), git, true), None);
    assert_eq!(system_settings_file(&env(&[("GIT_CONFIG_NOSYSTEM", "1")]), git, false), Some(PathBuf::from("/etc/gitconfig")));
}

#[test]
fn nosystem_is_on_where_git_reads_it_as_on() {
    for on in ["1", "2", "-1", " 1", "010", "0x1", "0b1", "0B10", "1k", "true", "TRUE", "yes", "On"] {
        assert!(git_turns_on(on), "{on:?}");
    }
    for off in ["", "0", "00", "0x0", "0b0", "0b2", "false", "no", "off", "garbage"] {
        assert!(!git_turns_on(off), "{off:?}");
    }
}

#[test]
fn a_path_with_nothing_there_is_not_unreadable() {
    let isolated = saw_platform::sandbox::Isolated::new("scopes-absent").unwrap();
    assert!(!there_but_unreadable(&isolated.root().join("absent")));
    assert!(!there_but_unreadable(&isolated.root().join("absent").join("below")));
    assert!(there_but_unreadable(&isolated.folder("a-folder").unwrap()));
    assert!(there_but_unreadable(&isolated.pipe("a-pipe").unwrap()));
    assert!(!there_but_unreadable(Path::new("/dev/null")));
}

mod running_git {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use saw_git::operator_settings::settings_with_origin;
    use saw_git::{Folders, Git};
    use saw_platform::sandbox::Isolated;

    const HELPER: &[u8] = b"[credential]\n\thelper = store\n";

    fn git_in(isolated: &Isolated) -> Git {
        let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
        Git::new(folders, isolated.sandbox().env().variables().clone())
    }

    fn helpers(git: &Git) -> Option<usize> {
        settings_with_origin(git, &["--get-regexp", "credential"]).map(|entries| entries.len())
    }

    #[test]
    fn a_readable_home_settings_file_gives_its_entries() {
        let isolated = Isolated::new("scopes-readable").unwrap();
        isolated.file("home/.gitconfig", HELPER).unwrap();
        assert_eq!(helpers(&git_in(&isolated)), Some(1));
    }

    #[test]
    fn a_home_settings_file_without_read_permission_is_unknown_not_empty() {
        if saw_platform::account::user_id() == 0 {
            eprintln!("skipped a_home_settings_file_without_read_permission_is_unknown_not_empty: root reads a mode-000 file");
            return;
        }
        let isolated = Isolated::new("scopes-locked").unwrap();
        let file = isolated.file("home/.gitconfig", HELPER).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
        let read = helpers(&git_in(&isolated));
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read, None, "an unreadable home settings file read as empty");
    }

    #[test]
    fn the_null_device_as_the_global_or_system_settings_gives_the_real_answer() {
        let isolated = Isolated::new("scopes-null").unwrap();
        isolated.file("home/.gitconfig", HELPER).unwrap();
        let mut variables = isolated.sandbox().env().variables().clone();
        variables.insert("GIT_CONFIG_SYSTEM".to_string(), "/dev/null".to_string());
        let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
        assert_eq!(helpers(&Git::new(folders.clone(), variables.clone())), Some(1));
        variables.insert("GIT_CONFIG_GLOBAL".to_string(), "/dev/null".to_string());
        assert_eq!(helpers(&Git::new(folders, variables)), Some(0));
    }

    #[test]
    fn a_relative_home_or_global_or_xdg_folder_is_unknown() {
        for (name, value) in [("HOME", "rel"), ("GIT_CONFIG_GLOBAL", "rel/g"), ("XDG_CONFIG_HOME", "rel")] {
            let isolated = Isolated::new("scopes-relative").unwrap();
            isolated.file("home/.gitconfig", HELPER).unwrap();
            let mut variables = isolated.sandbox().env().variables().clone();
            variables.insert(name.to_string(), value.to_string());
            let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
            assert_eq!(helpers(&Git::new(folders, variables)), None, "{name}={value}");
        }
    }

    #[test]
    fn a_folder_at_the_xdg_settings_file_is_unknown_not_empty() {
        let isolated = Isolated::new("scopes-xdg-folder").unwrap();
        isolated.folder("home/.config/git/config").unwrap();
        assert_eq!(helpers(&git_in(&isolated)), None);
    }
}
