//! Tests that a fix judges and repairs the file a base's link by a whole path, or by the repository's own folder name, leads to in a checkout.

#![cfg(unix)]

mod support;

use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::linked_tool_folder::{CLEAN_TASKS, committed, linked, payload_tasks, written};
use support::payload_repository::{git, repository, saw};

const FIX_BRANCH: &str = "security/auto-clean-main";
const FILE: &str = "tools/e/tasks.json";

/// Make a repository in a sandbox whose operator has a name for commits.
fn sandboxed(name: &str) -> (Isolated, PathBuf) {
    let sandbox = Isolated::new(name).unwrap();
    let repo = repository(&sandbox);
    git(&sandbox, &repo, &["config", "user.name", "Operator"]);
    git(&sandbox, &repo, &["config", "user.email", "operator@example.invalid"]);
    (sandbox, repo)
}

/// Store on `main` a tasks file that `.vscode` leads to, then check out a branch without both.
fn on_a_branch_without(sandbox: &Isolated, repo: &Path, target: &str, tasks: &str) {
    git(sandbox, repo, &["branch", "work"]);
    written(repo, FILE, tasks);
    linked(repo, target, ".vscode");
    committed(sandbox, repo);
    git(sandbox, repo, &["checkout", "-q", "work"]);
}

/// Check that a fix takes the infected file out of `main` and changes nothing else there.
fn assert_repaired(sandbox: &Isolated, repo: &Path, said: &str) {
    assert!(said.contains("prepared 1 change(s)") && !said.contains("'main' is clean") && !said.contains("already clean"), "{said}");
    assert_eq!(git(sandbox, repo, &["diff", "--name-status", "main", FIX_BRANCH]), format!("D\t{FILE}"), "{said}");
}

/// Name a place in the repository through its own folder, from the folder above.
fn through_the_folder_above(repo: &Path) -> String {
    let above = repo.parent().unwrap();
    format!("../../{}/{}/tools/e", above.file_name().unwrap().to_str().unwrap(), repo.file_name().unwrap().to_str().unwrap())
}

#[test]
fn a_payload_main_holds_behind_a_link_by_a_whole_path_is_repaired_from_another_branch() {
    for whole in [true, false] {
        let (sandbox, repo) = sandboxed(&format!("fix-whole-link-{whole}"));
        let target = if whole { repo.join("tools/e").to_str().unwrap().to_string() } else { through_the_folder_above(&repo) };
        on_a_branch_without(&sandbox, &repo, &target, &payload_tasks());
        let said = saw(&sandbox, &repo, &["fix", "."], None).said();
        assert_repaired(&sandbox, &repo, &said);
        assert_eq!(git(&sandbox, &repo, &["show", &format!("{FIX_BRANCH}:.vscode")]), target);
    }
}

#[test]
fn a_payload_behind_a_link_by_the_repositorys_folder_name_is_repaired_from_a_linked_worktree() {
    let (sandbox, repo) = sandboxed("fix-link-by-folder-name");
    on_a_branch_without(&sandbox, &repo, &format!("../{}/tools/e", repo.file_name().unwrap().to_str().unwrap()), &payload_tasks());
    let beside = repo.with_file_name("beside");
    git(&sandbox, &repo, &["worktree", "add", "-q", "-b", "side", beside.to_str().unwrap()]);
    let said = saw(&sandbox, &beside, &["fix", "."], None).said();
    assert_repaired(&sandbox, &repo, &said);
}

#[test]
fn a_link_by_a_whole_path_into_another_worktree_is_judged_by_the_file_there() {
    let (sandbox, repo) = sandboxed("fix-link-into-a-worktree");
    let beside = repo.with_file_name("beside");
    written(&repo, FILE, CLEAN_TASKS);
    linked(&repo, beside.join(FILE).to_str().unwrap(), ".vscode/tasks.json");
    committed(&sandbox, &repo);
    git(&sandbox, &repo, &["worktree", "add", "-q", "-b", "side", beside.to_str().unwrap()]);
    written(&beside, FILE, &payload_tasks());
    for folder in [&repo, &beside] {
        let said = saw(&sandbox, folder, &["fix", "."], None).said();
        assert!(said.contains("prepared 1 change(s)") && !said.contains("'main' already clean"), "{said}");
        assert_eq!(git(&sandbox, &repo, &["diff", "--name-status", "main", FIX_BRANCH]), "D\t.vscode/tasks.json", "{said}");
    }
}

#[test]
fn a_linked_tasks_file_by_a_whole_path_is_repaired_in_the_checkout_and_in_main() {
    let (sandbox, repo) = sandboxed("fix-whole-link-to-a-file");
    written(&repo, FILE, &payload_tasks());
    linked(&repo, repo.join(FILE).to_str().unwrap(), ".vscode/tasks.json");
    committed(&sandbox, &repo);
    let said = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert_repaired(&sandbox, &repo, &said);
    assert!(repo.join(".vscode/tasks.json").is_symlink() && !repo.join(FILE).exists(), "{said}");
}

#[test]
fn a_clean_folder_behind_a_link_by_a_whole_path_changes_nothing() {
    let (sandbox, repo) = sandboxed("fix-whole-link-clean");
    on_a_branch_without(&sandbox, &repo, repo.join("tools/e").to_str().unwrap(), CLEAN_TASKS);
    let said = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert!(said.contains("'main' already clean"), "{said}");
}

#[test]
fn a_link_by_a_whole_path_to_a_file_git_ignores_leaves_that_file() {
    let (sandbox, repo) = sandboxed("fix-whole-link-ignored");
    written(&repo, ".gitignore", "tools/\n");
    on_a_branch_without(&sandbox, &repo, repo.join("tools/e").to_str().unwrap(), &payload_tasks());
    let before = std::fs::read(repo.join(FILE)).unwrap();
    let said = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert_eq!(std::fs::read(repo.join(FILE)).unwrap(), before, "{said}");
}
