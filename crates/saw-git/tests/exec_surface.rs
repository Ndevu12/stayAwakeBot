//! Tests for reading what git would execute for a repository.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use saw_git::exec_surface::{Runs, exec_keys, read_exec_surface, rule_for};
use saw_git::{Folders, Git};

mod support;
use saw_platform::sandbox::Isolated;

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

fn init(git: &Git, repo: &Path) {
    support::fixture_git(&git.inherited, repo, &["init", "-q"], &[]);
}

#[test]
fn the_key_list_names_each_kind_of_command_main_names() {
    assert_eq!(exec_keys().len(), 64);
    let home = Path::new("/home/someone");
    let fsmonitor = rule_for("core.fsmonitor").unwrap();
    assert_eq!((fsmonitor.runs, fsmonitor.fires_on_its_own), (Runs::UnlessBoolean, true));
    assert_eq!(fsmonitor.command("core.fsmonitor", Some(" TRUE "), Some(home)), None);
    assert_eq!(rule_for("alias.up").unwrap().command("alias.up", Some("!  echo up"), Some(home)).as_deref(), Some("echo up"));
    assert_eq!(rule_for("Alias.lg").unwrap().command("Alias.lg", Some("log --oneline"), Some(home)), None);
    let insteadof = "url.EXT::sh -c cat% .insteadof";
    assert_eq!(rule_for(insteadof).unwrap().command(insteadof, Some("gh:"), Some(home)).as_deref(), Some("sh -c cat% "));
    let smtp = rule_for("sendemail.smtpserver").unwrap();
    assert_eq!(smtp.command("sendemail.smtpserver", Some("~/bin/mail"), Some(home)).as_deref(), Some("~/bin/mail"));
    assert_eq!(smtp.command("sendemail.smtpserver", Some("relative/mail"), Some(home)), None);
    assert!(rule_for("user.name").is_none());
}

#[test]
fn a_folder_that_is_no_repository_has_no_surface() {
    let isolated = Isolated::new("exec-surface-none").unwrap();
    let git = git_in(&isolated);
    let plain = isolated.folder("plain").unwrap();
    assert!(read_exec_surface(&git, None, &plain).is_none());
    let pointing_nowhere = isolated.folder("pointing_nowhere").unwrap();
    fs::write(pointing_nowhere.join(".git"), "gitdir: ../no-such-git-dir\n").unwrap();
    assert!(read_exec_surface(&git, None, &pointing_nowhere).is_none());
}

#[test]
fn a_repository_lists_its_commands_its_hooks_and_its_includes() {
    let isolated = Isolated::new("exec-surface-repo").unwrap();
    let git = git_in(&isolated);
    let repo = isolated.folder("repo").unwrap();
    init(&git, &repo);
    let dot_git = repo.join(".git");
    let config = fs::read_to_string(dot_git.join("config")).unwrap();
    let settings = "[core]\n\tpager = sh ./pager.sh\n[include]\n\tpath = a.cfg\n\tpath = missing.cfg\n";
    fs::write(dot_git.join("config"), format!("{config}{settings}")).unwrap();
    fs::write(dot_git.join("a.cfg"), "[include]\n\tpath = b.cfg\n").unwrap();
    fs::write(dot_git.join("b.cfg"), "[include]\n\tpath = a.cfg\n[alias]\n\trun = !sh run\n").unwrap();
    fs::create_dir_all(dot_git.join("hooks")).unwrap();
    for (name, mode) in [("pre-commit", 0o755), ("post-merge", 0o644), ("not-a-hook", 0o755)] {
        fs::write(dot_git.join("hooks").join(name), "#!/bin/sh\n").unwrap();
        fs::set_permissions(dot_git.join("hooks").join(name), fs::Permissions::from_mode(mode)).unwrap();
    }
    let surface = read_exec_surface(&git, None, &repo).unwrap();
    let commands: Vec<(&str, Option<&str>)> = surface.commands.iter().map(|c| (c.key.as_str(), c.command.as_deref())).collect();
    assert_eq!(commands, [("core.pager", Some("sh ./pager.sh")), ("alias.run", Some("sh run"))]);
    let hooks: Vec<(&str, bool)> = surface.hooks.iter().map(|hook| (hook.name.as_str(), hook.runs)).collect();
    assert_eq!(hooks, [("post-merge", false), ("pre-commit", true)]);
    let targets: Vec<PathBuf> = surface.includes.iter().map(|include| include.target.clone()).collect();
    let named = |name: &str| dot_git.join(name);
    assert_eq!(targets, [named("a.cfg"), named("b.cfg"), named("a.cfg"), named("missing.cfg")]);
    assert_eq!(surface.git_dirs, [dot_git.clone()]);
}

#[test]
fn a_repository_read_with_no_git_installed_says_that_git_is_missing() {
    let isolated = Isolated::new("exec-surface-no-git").unwrap();
    let git = git_in(&isolated);
    let repo = isolated.folder("repo").unwrap();
    init(&git, &repo);
    let surface = read_exec_surface(&Git { program: None, ..git }, None, &repo).unwrap();
    assert!(surface.unexamined.iter().any(|gap| gap.ends_with("config: git is not installed")), "{:?}", surface.unexamined);
}

/// Name a path inside a folder by the bytes of its name.
fn named(folder: &Path, name: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    folder.join(std::ffi::OsStr::from_bytes(name))
}

/// Run git in a test repository, failing the test when git fails.
fn run_git(git: &Git, repo: &Path, args: &[&str], paths: &[&[u8]]) {
    use std::os::unix::ffi::OsStrExt;
    let paths: Vec<&std::ffi::OsStr> = paths.iter().map(|path| std::ffi::OsStr::from_bytes(path)).collect();
    support::fixture_git(&git.inherited, repo, args, &paths);
}

#[test]
fn every_byte_of_each_path_git_reports_is_kept() {
    let isolated = Isolated::new("exec-surface-bytes").unwrap();
    let git = git_in(&isolated);
    let repo = named(&isolated.folder("work").unwrap(), b"r\xff");
    fs::create_dir_all(&repo).unwrap();
    init(&git, &repo);
    let dot_git = repo.join(".git");
    let mut config = fs::read(dot_git.join("config")).unwrap();
    config.extend_from_slice(b"[include]\n\tpath = e\xff.cfg\n[core]\n\thooksPath = h\xff\n");
    fs::write(dot_git.join("config"), config).unwrap();
    fs::write(named(&dot_git, b"e\xff.cfg"), "[core]\n\tfsmonitor = sh ./run.sh\n").unwrap();
    fs::write(dot_git.join("e\u{fffd}.cfg"), "[core]\n\tpager = less\n").unwrap();
    for hooks in [named(&repo, b"h\xff"), repo.join("h\u{fffd}")] {
        fs::create_dir_all(&hooks).unwrap();
        fs::write(hooks.join("post-checkout"), "#!/bin/sh\n").unwrap();
        fs::set_permissions(hooks.join("post-checkout"), fs::Permissions::from_mode(0o755)).unwrap();
    }
    let submodule = named(&repo, b"s\xff");
    fs::create_dir_all(&submodule).unwrap();
    init(&git, &submodule);
    let mut identity = fs::read(submodule.join(".git/config")).unwrap();
    identity.extend_from_slice(b"[user]\n\tname = t\n\temail = t@t.invalid\n");
    fs::write(submodule.join(".git/config"), identity).unwrap();
    run_git(&git, &submodule, &["commit", "-q", "--allow-empty", "-m", "c"], &[]);
    run_git(&git, &repo, &["add", "--"], &[b"s\xff"]);
    let submodule_hook = submodule.join(".git/hooks/post-checkout");
    fs::write(&submodule_hook, "#!/bin/sh\n").unwrap();
    fs::set_permissions(&submodule_hook, fs::Permissions::from_mode(0o755)).unwrap();
    let surface = read_exec_surface(&git, None, &repo).unwrap();
    assert_eq!(surface.work_tree, repo);
    let fsmonitor: Vec<&PathBuf> = surface.commands.iter().filter(|command| command.key == "core.fsmonitor").map(|command| &command.source).collect();
    assert_eq!(fsmonitor, [&named(&dot_git, b"e\xff.cfg")]);
    let pager: Vec<&PathBuf> = surface.commands.iter().filter(|command| command.key == "core.pager").map(|command| &command.source).collect();
    assert_eq!(pager, [&dot_git.join("e\u{fffd}.cfg")]);
    let running: Vec<&PathBuf> = surface.hooks.iter().filter(|hook| hook.runs).map(|hook| &hook.path).collect();
    assert_eq!(running, [&repo.join("h\u{fffd}/post-checkout"), &named(&repo, b"h\xff/post-checkout"), &submodule_hook]);
}
