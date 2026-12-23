//! `saw fix amend` where other paths hold the content of a file it repairs in place: what stays and what is named.
#![cfg(unix)]

#[path = "support/amend_repository.rs"]
mod amend_repository;

use amend_repository::{Repository, autorun_line, task_file};
use saw_model::fix_report::cause::Cause;

const SETTINGS: &str = ".vscode/settings.json";
const NESTED: &str = "web/.vscode/settings.json";
const COPY: &str = "docs/settings.txt";
const TASKS: &str = ".vscode/tasks.json";

/// Settings with `lines` among others that run nothing.
fn settings_file(lines: &str) -> String {
    format!("{{\n  \"editor.tabSize\": 2,\n{lines}  \"files.eol\": \"\\n\"\n}}\n")
}

/// Settings with the line that lets tasks run.
fn infected() -> String {
    settings_file(&autorun_line())
}

/// Tell whether a branch has the settings with the operator's own lines and none that lets tasks run.
fn repaired(repository: &Repository, branch: &str) -> bool {
    let left = repository.text_at(branch, SETTINGS);
    left.contains("editor.tabSize") && left.contains("files.eol") && !left.contains("Tasks")
}

/// Rewrite the history, check that no commit holds the infected settings at their own place, and give what the run names as left.
fn named_after_the_rewrite(repository: &Repository) -> Vec<String> {
    let ready = repository.rewritten();
    let harness = repository.stored("blob", &infected());
    let commits = repository.git(&["rev-list", "main"]);
    assert!(commits.lines().all(|commit| !repository.git(&["ls-tree", commit, SETTINGS]).contains(&harness)));
    assert!(repaired(repository, "main"));
    ready.leading_reasons.iter().filter(|reason| reason.cause == Cause::SameContentRemains).map(|reason| reason.detail.clone()).collect()
}

#[test]
fn repaired_settings_that_lay_in_another_folder_before_are_named_there() {
    let repository = Repository::new("amend-repaired-moved");
    repository.commit("start", &[("readme.md", "hello\n")]);
    repository.commit("settings", &[(NESTED, &infected())]);
    repository.git(&["mv", "web/.vscode", ".vscode"]);
    repository.commit("moved", &[(TASKS, &task_file())]);
    assert_eq!(named_after_the_rewrite(&repository), [format!("{NESTED} in past commits")]);
}

#[test]
fn a_copy_of_repaired_settings_stays_and_is_named_with_its_branch() {
    for merged in [false, true] {
        let repository = Repository::new(&format!("amend-repaired-copy-{merged}"));
        repository.commit("start", &[("readme.md", "hello\n"), (SETTINGS, &settings_file(""))]);
        let malware = [(SETTINGS, infected()), (TASKS, task_file())];
        let malware = malware.each_ref().map(|(path, text)| (*path, text.as_str()));
        if merged {
            repository.merge_with(&malware);
        } else {
            repository.commit("infected", &malware);
        }
        repository.commit("copied", &[(COPY, &infected())]);
        assert_eq!(named_after_the_rewrite(&repository), [format!("{COPY} on main")]);
        assert_eq!(repository.text_at("main", COPY), infected().trim_end());
    }
}

#[test]
fn settings_infected_on_two_branches_are_repaired_on_both_and_the_copy_is_named_once() {
    let repository = Repository::new("amend-repaired-other-branch");
    repository.commit("start", &[("readme.md", "hello\n"), (SETTINGS, &settings_file(""))]);
    repository.commit("copied", &[(COPY, &infected())]);
    repository.git(&["branch", "dev"]);
    repository.commit("infected", &[(SETTINGS, &infected()), (TASKS, &task_file())]);
    repository.git(&["checkout", "-q", "dev"]);
    repository.commit("infected on dev", &[(SETTINGS, &infected())]);
    repository.git(&["checkout", "-q", "main"]);
    assert_eq!(named_after_the_rewrite(&repository), [format!("{COPY} on dev and 1 more")]);
    assert!(repaired(&repository, "dev"));
}
