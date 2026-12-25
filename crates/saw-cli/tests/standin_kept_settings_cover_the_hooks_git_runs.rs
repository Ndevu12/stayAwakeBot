#![cfg(unix)]
//! Kept settings cover the hooks in the folder git itself runs hooks from, however `core.hooksPath`
//! names it. A hook changed or added there after keeping does not run, and the stand-in tells how to keep it.

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::account::{account_by_uid, user_id};
use saw_platform::sandbox::Isolated;
use support::kept::{Home, TOLD_HOW_TO_KEEP};

const CANNOT_CHECK: &str = "start programs that could not be checked. git ran without them.";

/// Climb from a folder to the top folder, one `..` for each folder below it once links are followed.
fn up_to_the_top_from(folder: &Path) -> String {
    "../".repeat(fs::canonicalize(folder).unwrap().components().count().saturating_sub(1))
}

/// Ask git for the folder `%(prefix)` stands for.
fn git_prefix(home: &Home) -> PathBuf {
    let done = support::run_in(&home.git, &["-c", "saw.probe=%(prefix)/", "config", "--type=path", "--get", "saw.probe"], &home.dir, &home.variables());
    assert!(done.success(), "{}", done.said());
    PathBuf::from(String::from_utf8(done.stdout).unwrap().trim_end())
}

fn commits_after_a_hook_changes(home: &Home, repo: &Path, hooks: &Path) {
    home.program(&hooks.join("pre-commit"), "kept-pre-commit");
    home.keep(repo);
    home.commit(repo);
    assert_eq!(home.ran(), "kept-pre-commit\n", "the kept hook did not run");
    home.program(&hooks.join("pre-commit"), "changed-pre-commit");
    home.program(&hooks.join("post-commit"), "added-post-commit");
    let done = home.commit(repo);
    assert_eq!(home.ran(), "", "a hook changed or added since keeping ran");
    assert!(done.said().contains(TOLD_HOW_TO_KEEP), "{}", done.said());
}

#[test]
fn a_hooks_folder_named_from_a_users_home_is_covered() {
    let home = Home::new(Isolated::new("standin-kept-hooks-user").unwrap());
    let account = account_by_uid(user_id()).expect("the account the tests run as");
    let hooks = home.dir.join("elsewhere");
    fs::create_dir_all(&hooks).unwrap();
    let repo = home.repository("repo");
    let named = format!("~{}/{}{}", account.name, up_to_the_top_from(&account.home), hooks.display());
    home.real(&repo, &["config", "core.hooksPath", &named]);
    commits_after_a_hook_changes(&home, &repo, &hooks);
}

#[test]
fn a_hooks_folder_named_from_where_git_is_installed_is_covered() {
    let home = Home::new(Isolated::new("standin-kept-hooks-prefix").unwrap());
    let hooks = home.dir.join("elsewhere");
    fs::create_dir_all(&hooks).unwrap();
    let repo = home.repository("repo");
    let named = format!("%(prefix)/{}{}", up_to_the_top_from(&git_prefix(&home)), hooks.display());
    home.real(&repo, &["config", "core.hooksPath", &named]);
    commits_after_a_hook_changes(&home, &repo, &hooks);
}

fn commits_telling_the_settings_cannot_be_checked(home: &Home, repo: &Path) {
    let done = home.commit(repo);
    assert_eq!(home.ran(), "", "a hook ran from settings that could not be checked");
    assert!(done.said().contains(CANNOT_CHECK) && !done.said().contains(TOLD_HOW_TO_KEEP), "{}", done.said());
}

#[test]
fn a_hooks_folder_that_is_not_there_is_never_kept_and_the_stand_in_says_so() {
    let home = Home::new(Isolated::new("standin-kept-hooks-missing").unwrap());
    let repo = home.repository("repo");
    home.real(&repo, &["config", "core.hooksPath", &home.dir.join("not-yet").display().to_string()]);
    home.program(&repo.join(".git/hooks/pre-commit"), "default-folder-hook");
    assert!(home.fingerprint(&repo).is_err(), "a hooks folder that is not there read as one with no hooks");
    commits_telling_the_settings_cannot_be_checked(&home, &repo);
}

#[test]
fn a_hooks_folder_git_does_not_name_plainly_is_never_kept_and_the_stand_in_says_so() {
    let home = Home::new(Isolated::new("standin-kept-hooks-emptied").unwrap());
    let repo = home.repository("repo");
    home.program(&home.dir.join("hooks-a/pre-commit"), "named-folder-hook");
    home.program(&repo.join(".git/hooks/pre-commit"), "default-folder-hook");
    let config = repo.join(".git/config");
    let emptied = format!("[core]\n\thooksPath = {}\n\thooksPath =\n", home.dir.join("hooks-a").display());
    fs::write(&config, fs::read_to_string(&config).unwrap() + &emptied).unwrap();
    assert!(home.fingerprint(&repo).is_err(), "an emptied hooks folder read as one saw can check");
    commits_telling_the_settings_cannot_be_checked(&home, &repo);
}

#[test]
fn a_hook_that_is_a_link_is_named_when_it_does_not_run() {
    let home = Home::new(Isolated::new("standin-kept-hooks-link").unwrap());
    let repo = home.repository("repo");
    home.program(&repo.join("scripts/check.sh"), "linked-pre-commit");
    std::os::unix::fs::symlink("../../scripts/check.sh", repo.join(".git/hooks/pre-commit")).unwrap();
    let done = home.commit(&repo);
    assert_eq!(home.ran(), "", "a hook not kept ran");
    assert!(done.said().contains("the pre-commit hook"), "{}", done.said());
}

#[test]
fn kept_hooks_run_from_the_default_folder_the_home_a_relative_folder_and_husky() {
    let home = Home::new(Isolated::new("standin-kept-hooks-still-run").unwrap());
    let default = home.repository("default");
    home.program(&default.join(".git/hooks/pre-commit"), "default-hook");
    let in_home = home.repository("in-home");
    home.real(&in_home, &["config", "core.hooksPath", "~/my-hooks"]);
    home.program(&home.dir.join("my-hooks/pre-commit"), "home-hook");
    let relative = home.repository("relative");
    home.real(&relative, &["config", "core.hooksPath", ".githooks"]);
    home.program(&relative.join(".githooks/pre-commit"), "relative-hook");
    let husky = home.repository("husky");
    home.real(&husky, &["config", "core.hooksPath", ".husky/_"]);
    fs::create_dir_all(husky.join(".husky/_")).unwrap();
    support::script(&husky.join(".husky/_/pre-commit"), "#!/bin/sh\n. \"$(dirname \"$0\")/h\"\n");
    fs::write(husky.join(".husky/_/h"), format!("echo husky-hook >> {:?}\n", home.log)).unwrap();
    for (repo, said) in [(&default, "default-hook"), (&in_home, "home-hook"), (&relative, "relative-hook"), (&husky, "husky-hook")] {
        home.keep(repo);
        let done = home.commit(repo);
        assert_eq!(home.ran(), format!("{said}\n"), "a kept hook did not run: {}", done.said());
        assert!(!done.said().contains(TOLD_HOW_TO_KEEP), "{}", done.said());
    }
}
