//! `saw fix amend` where the operator's own settings let tasks run beside a clean tasks file, before or after a worm's tasks.

#[path = "support/amend_repository.rs"]
mod amend_repository;

use amend_repository::{Repository, autorun_line, task_file};

const SETTINGS: &str = ".vscode/settings.json";
const TASKS: &str = ".vscode/tasks.json";
const CLEAN_TASKS: &str = r#"{"version": "2.0.0", "tasks": [{"label": "build", "type": "shell", "command": "make"}]}"#;

/// Settings that let tasks run, with one more line to tell versions apart.
fn settings(tab: usize) -> String {
    format!("{{\n  \"editor.tabSize\": {tab},\n{}  \"files.eol\": \"\\n\"\n}}\n", autorun_line())
}

/// Commit some files and give the commit.
fn commit(repository: &Repository, message: &str, files: &[(&str, &str)]) -> String {
    repository.commit(message, files);
    repository.git(&["rev-parse", "HEAD"])
}

/// Rewrite the history and tell for each commit whether its settings let tasks run.
fn runs_tasks_after(repository: &Repository, commits: &[String]) -> Vec<bool> {
    let ready = repository.rewritten();
    let now = |commit: &String| ready.mapping.get(commit).unwrap_or(commit).clone();
    commits.iter().map(|commit| repository.text_at(&now(commit), SETTINGS).contains(autorun_line().trim())).collect()
}

#[test]
fn own_settings_beside_clean_tasks_keep_their_line() {
    let repository = Repository::new("own-line");
    let commits = [
        commit(&repository, "my settings and tasks", &[(SETTINGS, &settings(2)), (TASKS, CLEAN_TASKS)]),
        commit(&repository, "worm", &[(TASKS, &task_file())]),
        commit(&repository, "my tasks again", &[(TASKS, CLEAN_TASKS)]),
        commit(&repository, "my next settings", &[(SETTINGS, &settings(8))]),
    ];
    assert_eq!(runs_tasks_after(&repository, &commits), [true, false, true, true]);
}

#[test]
fn own_settings_keep_their_line_before_a_worm_that_is_still_there() {
    let repository = Repository::new("own-line-worm-now");
    let commits = [
        commit(&repository, "my settings and tasks", &[(SETTINGS, &settings(2)), (TASKS, CLEAN_TASKS)]),
        commit(&repository, "worm", &[(TASKS, &task_file())]),
        commit(&repository, "my next settings", &[(SETTINGS, &settings(8))]),
    ];
    assert_eq!(runs_tasks_after(&repository, &commits), [true, false, false]);
}

#[test]
fn own_settings_keep_their_line_after_the_tasks_file_goes() {
    let repository = Repository::new("own-line-no-tasks");
    let first = commit(&repository, "my settings and tasks", &[(SETTINGS, &settings(2)), (TASKS, CLEAN_TASKS)]);
    let worm = commit(&repository, "worm", &[(TASKS, &task_file())]);
    repository.delete(TASKS);
    let last = repository.git(&["rev-parse", "HEAD"]);
    assert_eq!(runs_tasks_after(&repository, &[first, worm, last]), [true, false, true]);
}

#[test]
fn own_settings_that_were_never_beside_the_worms_tasks_keep_their_line() {
    let repository = Repository::new("own-line-apart");
    commit(&repository, "start", &[("a.js", "1\n")]);
    commit(&repository, "worm", &[(TASKS, &task_file())]);
    repository.delete(TASKS);
    let mine = commit(&repository, "my settings", &[(SETTINGS, &settings(2))]);
    assert_eq!(runs_tasks_after(&repository, &[mine]), [true]);
}

#[test]
fn own_settings_on_a_branch_from_before_the_worm_keep_their_line() {
    let repository = Repository::new("own-line-branch");
    let first = commit(&repository, "my settings and tasks", &[(SETTINGS, &settings(2)), (TASKS, CLEAN_TASKS)]);
    repository.git(&["branch", "-q", "older"]);
    let worm = commit(&repository, "worm", &[(TASKS, &task_file())]);
    assert_eq!(runs_tasks_after(&repository, &[first, worm]), [true, false]);
    assert!(repository.text_at("older", SETTINGS).contains(autorun_line().trim()));
}

#[test]
fn own_settings_lose_their_line_in_the_merge_that_brings_the_worms_tasks() {
    let repository = Repository::new("own-line-merge");
    commit(&repository, "start", &[("a.js", "1\n")]);
    repository.git(&["checkout", "-q", "-b", "side"]);
    let worm = commit(&repository, "worm", &[(TASKS, &task_file())]);
    repository.git(&["checkout", "-q", "main"]);
    let mine = commit(&repository, "my settings", &[(SETTINGS, &settings(2))]);
    repository.git(&["merge", "-q", "--no-ff", "-m", "merge side", "side"]);
    let merge = repository.git(&["rev-parse", "HEAD"]);
    repository.git(&["branch", "-q", "-D", "side"]);
    let next = commit(&repository, "my tasks", &[(TASKS, CLEAN_TASKS)]);
    let ready = repository.rewritten();
    assert!(!repository.files_at(&ready.mapping[&worm]).contains(TASKS), "{:?}", ready.leading_reasons);
    for commit in [mine, merge, next] {
        assert!(!repository.text_at(&ready.mapping[&commit], SETTINGS).contains(autorun_line().trim()));
    }
}

#[test]
fn settings_that_came_with_the_worm_lose_their_line_beside_clean_tasks_too() {
    let repository = Repository::new("worms-line");
    commit(&repository, "start", &[(TASKS, CLEAN_TASKS)]);
    let commits = [
        commit(&repository, "worm", &[(SETTINGS, &settings(2)), (TASKS, &task_file())]),
        commit(&repository, "my tasks again", &[(TASKS, CLEAN_TASKS)]),
        commit(&repository, "my next settings", &[(SETTINGS, &settings(8))]),
    ];
    assert_eq!(runs_tasks_after(&repository, &commits), [false, false, false]);
}

#[test]
fn settings_that_came_just_before_the_worms_tasks_lose_their_line() {
    let repository = Repository::new("worms-line-first");
    commit(&repository, "start", &[("a.js", "1\n")]);
    let commits = [
        commit(&repository, "settings", &[(SETTINGS, &settings(2))]),
        commit(&repository, "worm", &[(TASKS, &task_file())]),
        commit(&repository, "clean tasks", &[(TASKS, CLEAN_TASKS)]),
    ];
    assert_eq!(runs_tasks_after(&repository, &commits), [false, false, false]);
}

#[test]
fn a_line_the_worm_switched_on_goes_and_the_operators_switched_off_stays() {
    let off = settings(2).replace("\"on\"", "\"off\"");
    let repository = Repository::new("worms-switch");
    let commits = [
        commit(&repository, "my settings and tasks", &[(SETTINGS, &off), (TASKS, CLEAN_TASKS)]),
        commit(&repository, "worm", &[(SETTINGS, &settings(2)), (TASKS, &task_file())]),
        commit(&repository, "my tasks again", &[(TASKS, CLEAN_TASKS)]),
        commit(&repository, "my settings again", &[(SETTINGS, &off)]),
    ];
    assert_eq!(runs_tasks_after(&repository, &commits), [false, false, false, false]);
    assert_eq!(repository.text_at("main", SETTINGS), off.trim_end());
    assert_eq!(repository.text_at(&commits[0], SETTINGS), off.trim_end());
}

#[test]
fn settings_that_run_tasks_by_themselves_lose_their_line_beside_clean_tasks() {
    let hiding = settings(2).replace("{\n", "{\n  \"task.reveal\": \"never\",\n  \"terminal.integrated.hideOnStartup\": \"always\",\n");
    let repository = Repository::new("worms-panels");
    let commits = [
        commit(&repository, "my settings and tasks", &[(SETTINGS, &settings(2)), (TASKS, CLEAN_TASKS)]),
        commit(&repository, "worm", &[(TASKS, &task_file())]),
        commit(&repository, "worm hides", &[(SETTINGS, &hiding), (TASKS, CLEAN_TASKS)]),
        commit(&repository, "my settings again", &[(SETTINGS, &settings(4))]),
    ];
    assert_eq!(runs_tasks_after(&repository, &commits), [true, false, false, true]);
}

#[test]
fn a_tasks_file_that_leads_elsewhere_makes_no_line_the_operators() {
    let repository = Repository::new("worms-link");
    commit(&repository, "start", &[("tools/tasks.json", CLEAN_TASKS)]);
    repository.git(&["config", "core.symlinks", "false"]);
    let link = repository.stored("blob", "../tools/tasks.json");
    repository.write(&[(SETTINGS, &settings(2))]);
    repository.git(&["add", "-A"]);
    repository.git(&["update-index", "--add", "--cacheinfo", &format!("120000,{link},{TASKS}")]);
    repository.git(&["commit", "-q", "-m", "settings beside a link"]);
    let linked = repository.git(&["rev-parse", "HEAD"]);
    repository.git(&["reset", "-q", "--hard"]);
    repository.git(&["rm", "-q", TASKS]);
    let commits = [linked, commit(&repository, "worm", &[(TASKS, &task_file())]), commit(&repository, "clean tasks", &[(TASKS, CLEAN_TASKS)])];
    assert_eq!(runs_tasks_after(&repository, &commits), [false, false, false]);
}

#[test]
fn own_settings_in_a_commit_only_a_tag_holds_stay_and_the_tag_is_named() {
    let repository = Repository::new("own-line-tag");
    let first = commit(&repository, "my settings and tasks", &[(SETTINGS, &settings(2)), (TASKS, CLEAN_TASKS)]);
    repository.git(&["checkout", "-q", "--detach"]);
    let worm = commit(&repository, "worm", &[(TASKS, &task_file())]);
    repository.git(&["tag", "kept", &worm]);
    repository.git(&["checkout", "-q", "main"]);
    let refusal = repository.outcome().err().expect("nothing on a branch to rewrite");
    assert!(format!("{:?}", refusal.reasons).contains("kept"), "{:?}", refusal.reasons);
    assert!(repository.text_at(&first, SETTINGS).contains(autorun_line().trim()));
}

#[test]
fn a_line_the_operator_adds_after_the_clean_up_stays_and_the_worms_file_that_comes_back_does_not() {
    let repository = Repository::new("own-line-later");
    commit(&repository, "start", &[(TASKS, CLEAN_TASKS)]);
    let worm = commit(&repository, "worm", &[(SETTINGS, &settings(2)), (TASKS, &task_file())]);
    let cleaned = "{\"editor.tabSize\": 2}\n";
    commit(&repository, "clean up", &[(SETTINGS, cleaned), (TASKS, CLEAN_TASKS)]);
    let mine = commit(&repository, "my line", &[(SETTINGS, &settings(6))]);
    commit(&repository, "no line", &[(SETTINGS, cleaned)]);
    let back = commit(&repository, "the worm's file again", &[(SETTINGS, &settings(2))]);
    let after = commit(&repository, "one more line", &[(SETTINGS, &settings(3))]);
    assert_eq!(runs_tasks_after(&repository, &[worm, mine, back, after]), [false, true, false, false]);
}
