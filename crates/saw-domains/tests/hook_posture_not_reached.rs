//! Tests that saw's hook reports name each repository saw's hooks do not reach, with why.

use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_domains::hook_posture::{not_reached_problems, repositories_not_reached, why_not_reached, HookAccount, NotReached, NOT_REACHED};
use saw_git::{real_git, Folders, Git};
use saw_platform::env::Environment;
use saw_platform::programs::{Asker, FolderAsker};
use saw_platform::sandbox::Isolated;

const TURNED_OFF: &str = "hook.saw-post-merge.enabled";

/// Build the sandbox's environment with no system git settings.
fn environment(isolated: &Isolated) -> Environment {
    let mut variables = isolated.sandbox().env().variables().clone();
    variables.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
    Environment::from_variables(variables)
}

/// Run git in a folder with the sandbox's environment.
fn git_in(environment: &Environment, folder: &Path, args: &[&str]) {
    let program = real_git(environment.os_variables()).expect("a git on the sandbox's PATH").display().to_string();
    let asker = FolderAsker { folder: folder.to_path_buf(), environment: environment.os_variables().clone(), input: None, timeout: Duration::from_secs(120) };
    let argv: Vec<String> = std::iter::once(program).chain(args.iter().map(|arg| arg.to_string())).collect();
    let done = asker.ask(&argv).expect("git ran and finished in time");
    assert!(done.code == Some(0), "git {args:?}: {}", String::from_utf8_lossy(&done.stderr));
}

/// Make a repository in the sandbox home, running git's settings in it.
fn repository(isolated: &Isolated, environment: &Environment, name: &str, settings: &[(&str, &str)]) -> PathBuf {
    let folder = isolated.folder(&format!("home/{name}")).unwrap();
    git_in(environment, &folder, &["init", "-q"]);
    for (setting, value) in settings {
        git_in(environment, &folder, &["config", setting, value]);
    }
    folder
}

/// Write a folder of the sandbox home with the home written `~`.
fn shown(name: &str) -> String {
    format!("~{}{name}", std::path::MAIN_SEPARATOR)
}

#[test]
fn only_a_repository_running_its_own_hooks_folder_can_go_unreached() {
    let turned_off = vec![TURNED_OFF.to_string()];
    assert_eq!(why_not_reached(false, true, Vec::new()), Some(NotReached::OlderGitRunsItsOwnHooksFolder));
    assert_eq!(why_not_reached(true, true, turned_off.clone()), Some(NotReached::TurnedOffInItsSettings(turned_off.clone())));
    assert_eq!(why_not_reached(true, true, Vec::new()), None);
    assert_eq!(why_not_reached(false, false, turned_off), None);
}

#[test]
fn each_cause_names_the_repositories_it_keeps_saws_hooks_from() {
    let isolated = Isolated::new("hooks-not-reached").unwrap();
    let environment = environment(&isolated);
    let git = Git::new(Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral").unwrap() }, environment.os_variables().clone());
    if git.program.is_none() {
        return;
    }
    let husky = repository(&isolated, &environment, "husky", &[("core.hooksPath", ".husky/_")]);
    let plain = repository(&isolated, &environment, "plain", &[]);
    let turned_off = repository(&isolated, &environment, "turned-off", &[("core.hooksPath", ".husky/_"), (TURNED_OFF, "false")]);
    let account = HookAccount::new(&git, &environment);
    let named = [husky.clone(), plain, turned_off.clone()];

    let older_git = repositories_not_reached(&account, &named, false);
    let older = NotReached::OlderGitRunsItsOwnHooksFolder;
    assert_eq!(older_git, vec![(husky, older.clone()), (turned_off.clone(), older)]);
    let told = not_reached_problems(&account, &named, false);
    assert!(told.iter().all(|problem| problem.code == NOT_REACHED && problem.repair == "saw govern install"), "{told:?}");
    assert!(told[0].message.contains(&shown("husky")) && told[0].message.contains("Update git to 2.54 or later, or run `saw govern install`."), "{told:?}");

    let settings_hooks_run = repositories_not_reached(&account, &named, true);
    assert_eq!(settings_hooks_run, vec![(turned_off, NotReached::TurnedOffInItsSettings(vec![TURNED_OFF.to_string()]))]);
    let told = not_reached_problems(&account, &named, true);
    assert!(told[0].message.contains(&shown("turned-off")) && told[0].message.ends_with("Remove that setting."), "{told:?}");
}

#[test]
fn a_hooks_folder_every_repository_shares_is_not_a_repositorys_own() {
    let isolated = Isolated::new("hooks-shared-folder").unwrap();
    let environment = environment(&isolated);
    let git = Git::new(Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral").unwrap() }, environment.os_variables().clone());
    if git.program.is_none() {
        return;
    }
    let shared = isolated.folder("home/shared-hooks").unwrap();
    git_in(&environment, &environment.home(), &["config", "--global", "core.hooksPath", &shared.display().to_string()]);
    let plain = repository(&isolated, &environment, "plain", &[]);
    let account = HookAccount::new(&git, &environment);
    assert_eq!(repositories_not_reached(&account, &[plain], false), Vec::new());
}
