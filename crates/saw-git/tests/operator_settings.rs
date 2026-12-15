//! Tests for reading the operator's git settings: a named settings file git could not read is an
//! unknown.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use saw_git::global_settings::list_global_settings;
use saw_git::operator_settings::{file_settings_with_origin, file_turns_on, git_could_not_read, settings_with_origin};
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

const HELPER: &[u8] = b"[credential]\n\thelper = store\n[extensions]\n\tworktreeConfig = true\n";

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

fn running_as_root() -> bool {
    saw_platform::account::user_id() == 0
}

fn is_unknown(git: &Git, file: &Path) -> bool {
    file_settings_with_origin(git, file, &["--get-regexp", "credential"]).is_none() && file_turns_on(git, file, "extensions.worktreeConfig").is_none()
}

#[test]
fn a_readable_settings_file_gives_its_entries() {
    let isolated = Isolated::new("settings-readable").unwrap();
    let git = git_in(&isolated);
    let file = isolated.file("config", HELPER).unwrap();
    let entries = file_settings_with_origin(&git, &file, &["--get-regexp", "credential"]).expect("a readable file is read");
    assert_eq!(entries.len(), 1);
    assert_eq!(file_turns_on(&git, &file, "extensions.worktreeConfig"), Some(true));
}

#[test]
fn saws_reads_run_with_the_operators_own_home_and_git_variables() {
    let isolated = Isolated::new("settings-operator").unwrap();
    let home = isolated.folder("home").unwrap();
    let settings = isolated.file("home/.gitconfig", HELPER).unwrap();
    let elsewhere = isolated.folder("elsewhere/.git").unwrap();
    let mut inherited = isolated.sandbox().env().os_variables().clone();
    for (name, value) in [("HOME", home.as_os_str()), ("XDG_CONFIG_HOME", home.as_os_str()), ("GIT_DIR", elsewhere.as_os_str())] {
        inherited.insert(name.into(), value.to_os_string());
    }
    inherited.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
    inherited.remove(std::ffi::OsStr::new("GIT_CONFIG_GLOBAL"));
    let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
    let git = Git::new(folders, inherited);
    let entries = settings_with_origin(&git, &["--get-regexp", "credential"]).expect("the operator's settings are read");
    assert_eq!(entries.len(), 1);
    let listed = list_global_settings(&git).expect("the global settings are listed");
    assert_eq!(listed.code, Some(0), "{}", String::from_utf8_lossy(&listed.stderr));
    assert_eq!(file_turns_on(&git, &settings, "extensions.worktreeConfig"), Some(true));
}

#[test]
fn a_missing_settings_file_reads_as_empty() {
    let isolated = Isolated::new("settings-missing").unwrap();
    let git = git_in(&isolated);
    let file = isolated.root().join("absent");
    assert_eq!(file_settings_with_origin(&git, &file, &["--get-regexp", "credential"]), Some(Vec::new()));
}

#[test]
fn a_settings_file_without_read_permission_is_unknown_not_empty() {
    if running_as_root() {
        eprintln!("skipped a_settings_file_without_read_permission_is_unknown_not_empty: root reads a mode-000 file");
        return;
    }
    let isolated = Isolated::new("settings-locked").unwrap();
    let git = git_in(&isolated);
    let file = isolated.file("config", HELPER).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
    let unknown = is_unknown(&git, &file);
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(unknown, "a settings file git could not open read as empty");
}

#[test]
fn a_folder_named_as_the_settings_file_is_unknown_not_empty() {
    let isolated = Isolated::new("settings-folder").unwrap();
    let git = git_in(&isolated);
    let folder = isolated.folder("config").unwrap();
    assert!(is_unknown(&git, &folder), "a folder named as the settings file read as empty");
}

#[test]
fn a_locked_settings_file_under_a_folder_with_a_line_break_in_its_name_is_unknown() {
    if running_as_root() {
        eprintln!("skipped a_locked_settings_file_under_a_folder_with_a_line_break_in_its_name_is_unknown: root reads a mode-000 file");
        return;
    }
    let isolated = Isolated::new("settings-line-break").unwrap();
    let git = git_in(&isolated);
    let file = isolated.file("a\nb/config", HELPER).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
    let unknown = is_unknown(&git, &file);
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(unknown, "a locked settings file under a folder with a line break in its name read as empty");
}

#[test]
fn gits_own_warning_for_a_locked_file_with_control_characters_in_its_name_is_matched() {
    if running_as_root() {
        eprintln!("skipped gits_own_warning_for_a_locked_file_with_control_characters_in_its_name_is_matched: root reads a mode-000 file");
        return;
    }
    let isolated = Isolated::new("settings-control").unwrap();
    let git = git_in(&isolated);
    let file = isolated.file("c\x01\x1bd/config", HELPER).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
    let mut request = saw_git::Request::new(saw_git::Context::OperatorConfig, None, &["config", "--get-regexp", "credential"]);
    request.settings_file = Some(&file);
    let done = git.run(&request).unwrap();
    let unknown = is_unknown(&git, &file);
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(git_could_not_read(&done.stderr, &file), "{}", String::from_utf8_lossy(&done.stderr));
    assert!(unknown);
}

#[test]
fn a_warning_longer_than_gits_limit_is_matched_as_git_cuts_it() {
    let file = std::path::PathBuf::from(format!("/{}", "a".repeat(5000)));
    let mut printed = b"warning: unable to access '/".to_vec();
    printed.extend(std::iter::repeat_n(b'a', 4095 - printed.len()));
    printed.push(b'\n');
    assert!(git_could_not_read(&printed, &file));
}

#[test]
fn gits_warning_naming_a_file_with_a_line_break_counts_whole() {
    let file = Path::new("/home/a\nb/config");
    assert!(git_could_not_read(b"warning: unable to access '/home/a\nb/config': Permission denied\n", file));
    assert!(git_could_not_read(b"other\nwarning: unable to access '/home/a\nb/config': Permission denied\n", file));
    assert!(!git_could_not_read(b"x warning: unable to access '/home/a\nb/config': Permission denied\n", file));
}

#[test]
fn only_gits_warning_for_that_file_counts_as_unreadable() {
    let file = Path::new("/home/a/.git/config");
    assert!(git_could_not_read(b"warning: unable to access '/home/a/.git/config': Permission denied\n", file));
    assert!(!git_could_not_read(b"warning: unable to access '/home/b/.git/config': Permission denied\n", file));
    assert!(!git_could_not_read(b"error: unable to access '/home/a/.git/config': Permission denied\n", file));
    assert!(!git_could_not_read(b"", file));
}
