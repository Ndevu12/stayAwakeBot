//! Tests for the operator's global and system settings files: one that is there but cannot be read
//! makes the operator's settings an unknown.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use saw_git::operator_scopes::{global_settings_files, system_settings_file, there_but_unreadable};

fn env(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect()
}

#[test]
fn global_settings_are_the_xdg_file_and_the_home_file() {
    let home = env(&[("HOME", "/h")]);
    assert_eq!(global_settings_files(&home), vec![PathBuf::from("/h/.config/git/config"), PathBuf::from("/h/.gitconfig")]);
    let xdg = env(&[("HOME", "/h"), ("XDG_CONFIG_HOME", "/x")]);
    assert_eq!(global_settings_files(&xdg), vec![PathBuf::from("/x/git/config"), PathBuf::from("/h/.gitconfig")]);
    let named = env(&[("HOME", "/h"), ("GIT_CONFIG_GLOBAL", "/g")]);
    assert_eq!(global_settings_files(&named), vec![PathBuf::from("/g")]);
}

#[test]
fn the_system_settings_file_follows_gits_prefix_and_its_variables() {
    let git = Path::new("/usr/bin/git");
    assert_eq!(system_settings_file(&env(&[]), git), Some(PathBuf::from("/etc/gitconfig")));
    assert_eq!(system_settings_file(&env(&[]), Path::new("/opt/homebrew/bin/git")), Some(PathBuf::from("/opt/homebrew/etc/gitconfig")));
    assert_eq!(system_settings_file(&env(&[("GIT_CONFIG_SYSTEM", "/s")]), git), Some(PathBuf::from("/s")));
    assert_eq!(system_settings_file(&env(&[("GIT_CONFIG_NOSYSTEM", "1")]), git), None);
}

#[test]
fn a_path_with_nothing_there_is_not_unreadable() {
    let isolated = saw_platform::sandbox::Isolated::new("scopes-absent").unwrap();
    assert!(!there_but_unreadable(&isolated.root().join("absent")));
    assert!(!there_but_unreadable(&isolated.root().join("absent").join("below")));
    assert!(there_but_unreadable(&isolated.folder("a-folder").unwrap()));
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
    fn a_folder_at_the_xdg_settings_file_is_unknown_not_empty() {
        let isolated = Isolated::new("scopes-xdg-folder").unwrap();
        isolated.folder("home/.config/git/config").unwrap();
        assert_eq!(helpers(&git_in(&isolated)), None);
    }
}
