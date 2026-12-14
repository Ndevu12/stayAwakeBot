//! The git hooks on the autorun surface: which files of a hooks folder are hooks, what the support
//! beside them contributes, and how grading tells a hook saw installs.

#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};

use saw_domains::host::autorun::grade::SawHookScripts;
use saw_domains::host::autorun::surface::git_hooks::{git_hook_entries, runs_as_hook, support_kind, SawHooks, SupportKind};
use saw_git::hook_scripts::{render, saw_command};
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;

fn write(path: &Path, text: &str, executable: bool) {
    fs::create_dir_all(path.parent().expect("parent")).expect("folder");
    fs::write(path, text).expect("write");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(if executable { 0o755 } else { 0o644 })).expect("mode");
    }
    #[cfg(not(unix))]
    let _ = executable;
}

fn hooks_folder(isolated: &Isolated) -> PathBuf {
    isolated.folder("home/.config/git-template/hooks").expect("hooks folder")
}

#[test]
fn hook_names_are_git_events_and_saws_local_hooks() {
    assert!(runs_as_hook("pre-commit"));
    assert!(runs_as_hook("pre-push.local"));
    assert!(!runs_as_hook("pre-commit.local"));
    assert!(!runs_as_hook("pre-commit.sample"));
}

#[test]
#[cfg(unix)]
fn only_executable_hooks_become_entries_and_a_sourced_helper_lends_its_lines() {
    let isolated = Isolated::new("git-hooks-entries").expect("sandbox");
    let hooks = hooks_folder(&isolated);
    write(&hooks.join("pre-push"), "#!/bin/sh\n. \"$(dirname \"$0\")/lib/helper.sh\"\n", true);
    write(&hooks.join("commit-msg"), "#!/bin/sh\n/tmp/never\n", false);
    write(&hooks.join("pre-commit.sample"), "#!/bin/sh\n/tmp/sample\n", true);
    write(&hooks.join("lib/helper.sh"), "/tmp/helper-run\n", false);
    let mut unread = Vec::new();
    let entries = git_hook_entries(std::slice::from_ref(&hooks), &|_: &Path| true, &mut unread).expect("patterns answer");
    assert!(unread.is_empty(), "{unread:?}");
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];
    assert_eq!(texts(&entry.persistence), vec!["git-event:pre-push".to_string()]);
    assert_eq!(entry.argv, vec![entry.path.display().to_string()]);
    assert!(entry.shell_lines.iter().any(|line| line == "/tmp/helper-run"), "{:?}", entry.shell_lines);
    assert!(entry.shared.contains("/tmp/helper-run"));
}

#[test]
#[cfg(unix)]
fn a_hook_saw_installed_runs_saw_and_is_pristine_until_edited() {
    let isolated = Isolated::new("git-hooks-saw").expect("sandbox");
    let hooks = hooks_folder(&isolated);
    let script = render("post-checkout", "/usr/local/bin/saw", None).expect("saw writes a post-checkout hook");
    write(&hooks.join("post-checkout"), &script, true);
    let mut unread = Vec::new();
    let entries = git_hook_entries(std::slice::from_ref(&hooks), &|_: &Path| true, &mut unread).expect("patterns answer");
    assert_eq!(entries[0].argv, saw_command(&script).expect("patterns answer").expect("saw's command"));
    assert_eq!(entries[0].argv[0], "/usr/local/bin/saw");
    let judge = SawHooks::new(hooks.clone());
    assert!(judge.is_pristine(&script));
    let edited = format!("{script}/tmp/extra\n");
    assert!(!judge.is_pristine(&edited) && judge.claims_ours(&edited));
    assert!(judge.in_managed_dir(&hooks.join("post-checkout")));
    assert!(!judge.in_managed_dir(&isolated.root().join("elsewhere/post-checkout")));
}

#[test]
#[cfg(unix)]
fn an_executable_file_without_a_suffix_is_shell_only_where_executable_bits_mean_something() {
    let isolated = Isolated::new("git-hooks-kind").expect("sandbox");
    let hooks = hooks_folder(&isolated);
    let helper = hooks.join("helper");
    write(&helper, "/tmp/x\n", true);
    let never_shell = |_: &str| false;
    assert_eq!(support_kind(&helper, true, &never_shell), SupportKind::Shell);
    assert_eq!(support_kind(&helper, false, &never_shell), SupportKind::Notes);
    let binary = hooks.join("blob");
    fs::write(&binary, b"/tmp/x\0\x01").expect("write");
    assert_eq!(support_kind(&binary, true, &never_shell), SupportKind::Binary);
    write(&hooks.join("tool.js"), "#!/bin/sh\n", false);
    assert_eq!(support_kind(&hooks.join("tool.js"), true, &never_shell), SupportKind::Program);
}

#[test]
#[cfg(unix)]
fn a_folder_that_will_not_list_is_unread_and_an_absent_one_is_not() {
    use std::os::unix::fs::PermissionsExt;
    let isolated = Isolated::new("git-hooks-unread").expect("sandbox");
    let locked = isolated.folder("locked").expect("folder");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("mode");
    let mut unread = Vec::new();
    let found = git_hook_entries(&[locked.clone(), isolated.root().join("absent")], &|_: &Path| true, &mut unread);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).expect("mode");
    assert!(found.expect("patterns answer").is_empty());
    assert_eq!(texts(&unread), vec![locked.display().to_string()]);
}

fn texts(items: &[SurrogateText]) -> Vec<String> {
    items.iter().map(SurrogateText::with_surrogates_replaced).collect()
}
