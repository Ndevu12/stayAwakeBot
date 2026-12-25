//! `saw fix amend` on a merge that brought in files neither parent holds: what the rewritten merge records.
#![cfg(unix)]

#[path = "support/amend_repository.rs"]
mod amend_repository;

use std::collections::BTreeSet;

use amend_repository::{Repository, autorun_line, named, task_file};
use saw_model::fix_report::cause::Cause;

/// Settings with `lines` among others that run nothing.
fn settings_file(lines: &str) -> String {
    format!("{{\n  \"editor.tabSize\": 2,\n{lines}  \"files.eol\": \"\\n\"\n}}\n")
}

const SETTINGS: &str = ".vscode/settings.json";
const LAUNCH: (&str, &str) = (".vscode/launch.json", "{\"version\": \"0.2.0\", \"configurations\": []}\n");

#[test]
fn a_settings_file_the_merge_added_is_taken_out_whole() {
    let repository = Repository::new("amend-settings-added");
    repository.commit("start", &[("readme.md", "hello\n")]);
    let merge = repository.merge_with(&[(".vscode/tasks.json", &task_file()), (SETTINGS, &settings_file(&autorun_line())), LAUNCH]);
    repository.commit("later", &[("readme.md", "hello again\n")]);
    let ready = repository.rewritten();
    let clean = named(&["main.txt", "readme.md", "side.txt"]);
    assert_eq!(repository.files_at(&ready.mapping[&merge]), clean);
    assert_eq!(repository.files_at("main"), clean);
    assert_eq!(BTreeSet::from_iter(ready.removed), named(&[".vscode/launch.json", SETTINGS, ".vscode/tasks.json"]));
}

#[test]
fn a_settings_file_a_parent_held_keeps_its_other_settings() {
    let repository = Repository::new("amend-settings-held");
    repository.commit("start", &[("readme.md", "hello\n"), (SETTINGS, &settings_file(""))]);
    let merge = repository.merge_with(&[(".vscode/tasks.json", &task_file()), (SETTINGS, &settings_file(&autorun_line()))]);
    let ready = repository.rewritten();
    let replaced = &ready.mapping[&merge];
    assert_eq!(repository.files_at(replaced), named(&[SETTINGS, "main.txt", "readme.md", "side.txt"]));
    let left = repository.text_at(replaced, SETTINGS);
    assert!(left.contains("editor.tabSize") && left.contains("files.eol") && !left.contains("Tasks"), "{left}");
}

#[test]
fn a_settings_file_edited_after_the_merge_is_repaired_in_place() {
    let repository = Repository::new("amend-settings-edited");
    repository.commit("start", &[("readme.md", "hello\n")]);
    let merge = repository.merge_with(&[(".vscode/tasks.json", &task_file()), (SETTINGS, &settings_file(&autorun_line()))]);
    repository.commit("my own setting", &[(SETTINGS, &infected_with_mine())]);
    let edit = repository.git(&["rev-parse", "HEAD"]);
    let ready = repository.rewritten();
    assert_eq!(repository.files_at(&ready.mapping[&merge]), named(&[SETTINGS, "main.txt", "readme.md", "side.txt"]));
    let left = repository.text_at(&ready.mapping[&edit], SETTINGS);
    assert!(left.contains("editor.rulers") && !left.contains("Tasks"), "{left}");
}

/// Settings with one of the operator's own and the line that lets tasks run.
fn infected_with_mine() -> String {
    settings_file(&[autorun_line().as_str(), MINE].concat())
}

const MINE: &str = "  \"editor.rulers\": [100],\n";

/// Start a branch with the operator's own settings, which an ordinary commit then infects.
fn settings_infected_on(repository: &Repository, branch: &str) {
    repository.git(&["checkout", "-q", "-b", branch]);
    repository.commit("my settings", &[(SETTINGS, &settings_file(MINE))]);
    repository.commit("infected", &[(".vscode/tasks.json", &task_file()), (SETTINGS, &infected_with_mine())]);
    repository.git(&["checkout", "-q", "main"]);
}

#[test]
fn settings_another_branch_held_first_keep_its_own_after_a_merge_adds_the_same_file() {
    let repository = Repository::new("amend-settings-other-line");
    repository.commit("start", &[("readme.md", "hello\n")]);
    settings_infected_on(&repository, "mine");
    repository.merge_with(&[(".vscode/tasks.json", &task_file()), (SETTINGS, &infected_with_mine())]);
    repository.git(&["merge", "-q", "--no-ff", "-m", "merge mine", "mine"]);
    repository.rewritten();
    for branch in ["main", "mine"] {
        let left = repository.text_at(branch, SETTINGS);
        assert!(left.contains("editor.rulers") && !left.contains("Tasks"), "{branch}: {left}");
    }
}

#[test]
fn settings_on_a_branch_that_never_held_the_old_merge_stay() {
    let repository = Repository::new("amend-settings-other-branch");
    repository.commit("start", &[("readme.md", "hello\n")]);
    settings_infected_on(&repository, "mine");
    repository.merge_with(&[(".vscode/tasks.json", &task_file()), (SETTINGS, &infected_with_mine())]);
    repository.git(&["rm", "-q", "-r", ".vscode"]);
    repository.commit("cleaned by hand", &[("readme.md", "hello again\n")]);
    repository.rewritten();
    let left = repository.text_at("mine", SETTINGS);
    assert!(left.contains("editor.rulers") && !left.contains("Tasks"), "{left}");
}

#[test]
fn settings_moved_unchanged_after_the_merge_are_still_named() {
    let repository = Repository::new("amend-settings-moved-later");
    repository.commit("start", &[("readme.md", "hello\n")]);
    repository.merge_with(&[(".vscode/tasks.json", &task_file()), (SETTINGS, &settings_file(&autorun_line()))]);
    repository.git(&["rm", "-q", ".vscode/tasks.json"]);
    repository.write(&[(MOVED, &settings_file(&autorun_line()))]);
    repository.git(&["rm", "-q", SETTINGS]);
    repository.commit("moved", &[]);
    let ready = repository.rewritten();
    assert!(ready.leading_reasons.iter().any(|reason| reason.cause == Cause::SameContentRemains && reason.detail == format!("{MOVED} on main")));
}

#[test]
fn a_settings_file_an_ordinary_commit_added_is_repaired_in_place() {
    let repository = Repository::new("amend-settings-ordinary");
    repository.commit("start", &[("readme.md", "hello\n")]);
    repository.commit("settings", &[(".vscode/tasks.json", &task_file()), (SETTINGS, &settings_file(&autorun_line()))]);
    repository.rewritten();
    let left = repository.text_at("main", SETTINGS);
    assert!(left.contains("editor.tabSize") && !left.contains("Tasks"), "{left}");
}

#[test]
fn a_settings_file_only_an_old_merge_added_is_taken_out_whole() {
    let repository = Repository::new("amend-settings-old");
    repository.commit("start", &[("readme.md", "hello\n")]);
    let merge = repository.merge_with(&[(".vscode/tasks.json", &task_file()), (SETTINGS, &settings_file(&autorun_line()))]);
    repository.git(&["rm", "-q", "-r", ".vscode"]);
    repository.commit("cleaned by hand", &[("readme.md", "hello again\n")]);
    let ready = repository.rewritten();
    assert_eq!(repository.files_at(&ready.mapping[&merge]), named(&["main.txt", "readme.md", "side.txt"]));
}

/// A folder renamed on `main` while a side branch put settings into it, merged with `settings` at the new place.
fn settings_moved_by_a_merge(repository: &Repository, settings: &str) -> String {
    repository.commit("start", &[("web/a.txt", "one\n"), ("web/.vscode/launch.json", LAUNCH.1), ("web/.vscode/words.txt", "saw\n")]);
    repository.git(&["checkout", "-q", "-b", "side"]);
    repository.commit("settings", &[("web/.vscode/tasks.json", &task_file()), ("web/.vscode/settings.json", &settings_file(&autorun_line()))]);
    repository.git(&["checkout", "-q", "main"]);
    repository.git(&["mv", "web", "app"]);
    repository.git(&["commit", "-q", "-m", "rename"]);
    repository.git(&["-c", "merge.directoryRenames=true", "merge", "-q", "--no-ff", "--no-commit", "side"]);
    assert!(repository.path.join(MOVED).is_file(), "git moved the settings with their folder");
    repository.commit("merge side", &[(MOVED, settings)]);
    repository.git(&["branch", "-q", "-D", "side"]);
    repository.git(&["rev-parse", "HEAD"])
}

const MOVED: &str = "app/.vscode/settings.json";

#[test]
fn settings_git_itself_moved_in_an_old_merge_are_repaired_in_place() {
    for (name, own) in [("amend-settings-moved-old", ""), ("amend-settings-moved-and-edited", MINE)] {
        let repository = Repository::new(name);
        let merge = settings_moved_by_a_merge(&repository, &settings_file(&[autorun_line().as_str(), own].concat()));
        repository.git(&["rm", "-q", "-r", "app/.vscode"]);
        repository.commit("cleaned by hand", &[("app/a.txt", "three\n")]);
        let ready = repository.rewritten();
        let left = repository.text_at(&ready.mapping[&merge], MOVED);
        assert!(left.contains("editor.tabSize") && left.contains(own) && !left.contains("Tasks"), "{left}");
    }
}
