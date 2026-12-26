//! An editor setting that lets tasks run and the hidden task beside it are one payload where a merge or a push brings them together.
#![cfg(unix)]

mod support;

use std::fs;
use std::path::PathBuf;

use saw_platform::sandbox::Isolated;
use support::Output;
use support::payload_repository::{NO_COMMIT, git, repository, saw};

const SETTINGS: &str = ".vscode/settings.json";
const TASKS: &str = ".vscode/tasks.json";
const PLAIN_SETTINGS: &str = "{\"editor.tabSize\": 4}\n";

/// Settings that let tasks run on opening the folder.
fn allowing(tab: usize) -> String {
    ["{\n  \"editor.tabSize\": ", &tab.to_string(), ",\n  \"task.allow", "AutomaticTasks\": \"on\"\n}\n"].concat()
}

/// A task that runs on opening the folder and hides its terminal.
fn hidden_task(command: &str) -> String {
    let shown = "\"presentation\": {\"reveal\": \"never\", \"echo\": false, \"close\": true}";
    ["{\"version\": \"2.0.0\", \"tasks\": [{\"label\": \"check\", \"type\": \"shell\", \"command\": \"", command, "\", ", shown, ", \"runOptions\": {\"runOn\": \"folder", "Open\"}}]}\n"].concat()
}

/// A repository in a sandbox, and the commits made in it.
struct Project {
    sandbox: Isolated,
    repo: PathBuf,
}

impl Project {
    fn new(name: &str) -> Project {
        let sandbox = Isolated::new(name).unwrap();
        let repo = repository(&sandbox);
        Project { sandbox, repo }
    }

    fn git(&self, args: &[&str]) -> String {
        git(&self.sandbox, &self.repo, args)
    }

    /// Commit files, one with no text deleted. Gives the commit.
    fn commit(&self, files: &[(&str, &str)]) -> String {
        for (name, text) in files {
            let place = self.repo.join(name);
            fs::create_dir_all(place.parent().unwrap()).unwrap();
            if text.is_empty() { fs::remove_file(place).unwrap() } else { fs::write(place, text).unwrap() }
        }
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", "change"]);
        self.git(&["rev-parse", "HEAD"])
    }

    /// Commit the task on one branch, the settings on another, and merge them. Gives the merge.
    fn two_sides_and_their_merge(&self) -> String {
        self.git(&["checkout", "-q", "-b", "side"]);
        self.commit(&[(TASKS, &hidden_task("make lint"))]);
        self.git(&["checkout", "-q", "main"]);
        self.commit(&[(SETTINGS, &allowing(2))]);
        self.git(&["merge", "-q", "--no-edit", "side"]);
        self.git(&["rev-parse", "HEAD"])
    }

    /// Scan the repository with its past commits, giving what it printed.
    fn scanned(&self) -> String {
        String::from_utf8_lossy(&saw(&self.sandbox, &self.repo, &["scan", "--history", "."], None).stdout).into_owned()
    }

    /// Check a push of the branch to a remote that has a commit, which git has fetched or not.
    fn pushed(&self, remote_has: &str, fetched: bool) -> Output {
        self.pushed_as("main", remote_has, remote_has, fetched)
    }

    /// Check a push of what is checked out to a branch the remote has at a commit, beside its main branch.
    fn pushed_as(&self, branch: &str, branch_has: &str, main_has: &str, fetched: bool) -> Output {
        self.git(&["config", "remote.origin.url", "https://example.invalid/repo.git"]);
        self.git(&["config", "remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*"]);
        if fetched {
            self.git(&["update-ref", "refs/remotes/origin/main", main_has]);
        }
        let pushed = format!("refs/heads/{branch} {} refs/heads/{branch} {branch_has}\n", self.git(&["rev-parse", "HEAD"]));
        saw(&self.sandbox, &self.repo, &["hook", "run", "pre-push", "origin", "https://example.invalid/repo.git"], Some(pushed.as_bytes()))
    }
}

fn assert_stored_with_the_payload(printed: &str) {
    assert!(printed.contains(&format!("still stored with the payload in this repository's history: {SETTINGS}")), "{printed}");
}

fn assert_called_infected(done: &Output) {
    assert_eq!(done.code, Some(1), "{}", done.said());
    assert!(done.said().contains("WORM DETECTED") && done.said().contains(SETTINGS), "{}", done.said());
}

#[test]
fn a_scan_confirms_files_that_came_in_different_commits_or_from_two_sides_of_a_merge() {
    let project = Project::new("pairs-apart");
    project.commit(&[(SETTINGS, &allowing(2))]);
    project.commit(&[(TASKS, &hidden_task("make lint"))]);
    project.commit(&[(SETTINGS, PLAIN_SETTINGS)]);
    assert_stored_with_the_payload(&project.scanned());
    let merged = Project::new("pairs-merged");
    merged.two_sides_and_their_merge();
    merged.commit(&[(SETTINGS, PLAIN_SETTINGS)]);
    assert_stored_with_the_payload(&merged.scanned());
}

#[test]
fn a_scan_does_not_pair_versions_no_commit_held_together() {
    let project = Project::new("pairs-never");
    project.commit(&[(SETTINGS, PLAIN_SETTINGS)]);
    project.commit(&[(SETTINGS, &allowing(2))]);
    project.commit(&[(SETTINGS, "{\"editor.tabSize\": 8}\n")]);
    project.commit(&[(TASKS, &hidden_task("make lint"))]);
    let printed = project.scanned();
    assert!(printed.contains("no confirmed payload"), "{printed}");
}

#[test]
fn a_scan_does_not_pair_the_only_version_of_each_file_no_commit_held_together() {
    let (settings, task) = (allowing(2), hidden_task("make lint"));
    for (at, (first, second)) in [((SETTINGS, &settings), (TASKS, &task)), ((TASKS, &task), (SETTINGS, &settings))].into_iter().enumerate() {
        let project = Project::new(&format!("pairs-never-once-{at}"));
        project.commit(&[(first.0, first.1)]);
        project.commit(&[(first.0, "")]);
        project.commit(&[(second.0, second.1)]);
        let printed = project.scanned();
        assert!(printed.contains("History was read: no confirmed payload") && !printed.contains("INFECTED"), "{printed}");
        project.commit(&[(first.0, first.1)]);
        project.commit(&[(first.0, "")]);
        assert_stored_with_the_payload(&project.scanned());
    }
}

#[test]
fn a_scan_confirms_files_only_a_tagged_folder_a_stash_or_another_checkout_holds_together() {
    for keeper in ["tag", "stash", "checkout"] {
        let project = Project::new(&format!("pairs-kept-by-a-{keeper}"));
        let first = project.git(&["rev-parse", "HEAD"]);
        let settings = allowing(2);
        if keeper == "stash" {
            for (name, text) in [(SETTINGS, &settings), (TASKS, &hidden_task("make lint"))] {
                fs::create_dir_all(project.repo.join(".vscode")).unwrap();
                fs::write(project.repo.join(name), text).unwrap();
            }
            project.git(&["add", "-A"]);
            project.git(&["stash", "push", "-q"]);
        } else {
            let both = project.commit(&[(SETTINGS, &settings), (TASKS, &hidden_task("make lint"))]);
            project.git(&["reset", "-q", "--hard", &first]);
            let kept = project.repo.with_file_name("other");
            match keeper {
                "tag" => project.git(&["tag", "kept", &format!("{both}^{{tree}}")]),
                _ => project.git(&["worktree", "add", "-q", "--detach", kept.to_str().unwrap(), &both]),
            };
        }
        println!("{keeper}");
        assert_stored_with_the_payload(&project.scanned());
    }
}

#[test]
fn a_push_is_called_infected_for_a_merge_of_the_settings_and_the_task() {
    for fetched in [true, false] {
        let project = Project::new(&format!("pairs-push-merged-{fetched}"));
        let first = project.git(&["rev-parse", "HEAD"]);
        project.two_sides_and_their_merge();
        project.commit(&[(SETTINGS, PLAIN_SETTINGS)]);
        for _ in 0..2 {
            assert_called_infected(&project.pushed(&first, fetched));
        }
    }
}

#[test]
#[cfg(target_os = "linux")]
fn a_push_is_called_infected_where_the_folders_differ_only_in_letter_case() {
    let task = hidden_task("make lint");
    for (at, (settings, tasks)) in [(SETTINGS, ".VSCode/tasks.json"), ("Pkg/.vscode/settings.json", "pkg/.vscode/Tasks.json")].into_iter().enumerate() {
        let project = Project::new(&format!("pairs-letter-case-{at}"));
        let first = project.git(&["rev-parse", "HEAD"]);
        let own = project.commit(&[(settings, &allowing(2))]);
        let both = project.commit(&[(tasks, &task)]);
        project.commit(&[(settings, PLAIN_SETTINGS)]);
        for remote_has in [&first, &own, &both] {
            let done = project.pushed(remote_has, true);
            assert_eq!(done.code == Some(1), *remote_has != both, "{settings} {tasks}: {}", done.said());
        }
    }
}

#[test]
fn a_push_is_called_infected_for_a_merge_of_two_branches_each_pushed_before() {
    let project = Project::new("pairs-push-later-merge");
    let first = project.git(&["rev-parse", "HEAD"]);
    project.git(&["checkout", "-q", "-b", "side"]);
    let task = project.commit(&[(TASKS, &hidden_task("make lint"))]);
    assert_ne!(project.pushed(&first, true).code, Some(1));
    project.git(&["update-ref", "refs/remotes/origin/side", &task]);
    project.git(&["checkout", "-q", "main"]);
    let own = project.commit(&[(SETTINGS, &allowing(2))]);
    assert_ne!(project.pushed(&first, true).code, Some(1));
    project.git(&["merge", "-q", "--no-edit", "side"]);
    assert_called_infected(&project.pushed(&own, true));
}

#[test]
fn a_push_is_called_infected_for_a_task_that_joins_settings_the_remote_already_has() {
    let project = Project::new("pairs-joined");
    let own = project.commit(&[(SETTINGS, &allowing(2))]);
    assert_ne!(project.pushed(NO_COMMIT, false).code, Some(1));
    let joined = project.commit(&[(TASKS, &hidden_task("make lint"))]);
    project.commit(&[(TASKS, "")]);
    for _ in 0..2 {
        let done = project.pushed(&own, true);
        assert_called_infected(&done);
        assert!(done.said().contains(&joined[..7]), "{}", done.said());
    }
}

#[test]
fn a_push_is_called_infected_for_the_folder_a_link_to_the_settings_goes_over() {
    let project = Project::new("pairs-over-a-folder");
    fs::create_dir_all(project.repo.join(".vscode")).unwrap();
    std::os::unix::fs::symlink("../gone/../tools/settings.json", project.repo.join(SETTINGS)).unwrap();
    let own = project.commit(&[("tools/settings.json", &allowing(2)), (TASKS, &hidden_task("make lint"))]);
    assert_called_infected(&project.pushed(NO_COMMIT, false));
    project.commit(&[("gone/a", "1\n")]);
    assert_called_infected(&project.pushed(&own, true));
}

#[test]
fn a_first_push_is_called_infected_for_one_file_cleaned_after_the_two_met() {
    let task = hidden_task("make lint");
    for (first, second) in [((SETTINGS, allowing(2)), (TASKS, task.clone())), ((TASKS, task.clone()), (SETTINGS, allowing(2)))] {
        let project = Project::new(&format!("pairs-first-push-{}", first.0.len()));
        project.commit(&[(first.0, &first.1)]);
        project.commit(&[(second.0, &second.1), ("a.js", "1\n")]);
        project.commit(&[(first.0, "{\"version\": \"2.0.0\"}\n")]);
        for _ in 0..2 {
            assert_called_infected(&project.pushed(NO_COMMIT, false));
        }
    }
}

#[test]
fn a_push_is_called_infected_for_a_task_that_comes_back_after_the_settings_are_clean() {
    let project = Project::new("pairs-comes-back");
    let own = project.commit(&[(SETTINGS, &allowing(2))]);
    project.commit(&[(TASKS, &hidden_task("make lint")), ("a.js", "1\n")]);
    project.commit(&[(TASKS, ""), (SETTINGS, PLAIN_SETTINGS)]);
    project.commit(&[(TASKS, &hidden_task("make lint"))]);
    for _ in 0..2 {
        assert_called_infected(&project.pushed(&own, true));
    }
}

#[test]
fn a_push_is_called_infected_for_a_file_the_remote_names_in_other_letters() {
    for (theirs, theirs_text, mine, mine_text) in [(".vscode/Settings.json", allowing(2), TASKS, hidden_task("make lint")), (".vscode/Tasks.json", hidden_task("make lint"), SETTINGS, allowing(2))] {
        let project = Project::new(&format!("pairs-other-letters-{}", mine.len()));
        let own = project.commit(&[(theirs, &theirs_text)]);
        project.commit(&[(mine, &mine_text)]);
        let done = project.pushed(&own, true);
        assert!(done.code == Some(1) && done.said().contains("WORM DETECTED"), "{}", done.said());
    }
}

#[test]
fn a_push_that_cleans_the_task_on_the_remote_is_not_called_infected() {
    let project = Project::new("pairs-cleaned");
    let theirs = project.commit(&[(SETTINGS, &allowing(2)), (TASKS, &hidden_task("make lint"))]);
    project.commit(&[("a.js", "1\n")]);
    assert_ne!(project.pushed(&theirs, true).code, Some(1));
    project.commit(&[(TASKS, "{\"version\": \"2.0.0\", \"tasks\": []}\n")]);
    for _ in 0..2 {
        let done = project.pushed(&theirs, true);
        assert_ne!(done.code, Some(1), "{}", done.said());
    }
}

#[test]
fn a_new_branch_is_called_infected_for_the_two_files_it_serves() {
    let project = Project::new("pairs-new-branch");
    let theirs = project.commit(&[(SETTINGS, &allowing(2)), (TASKS, &hidden_task("make lint"))]);
    assert_called_infected(&project.pushed_as("next", NO_COMMIT, &theirs, true));
    project.commit(&[("a.js", "1\n")]);
    assert_called_infected(&project.pushed_as("next", NO_COMMIT, &theirs, true));
}

#[test]
fn a_pushed_tree_is_called_infected_for_the_two_files_it_holds() {
    let project = Project::new("pairs-tree");
    let first = project.git(&["rev-parse", "HEAD"]);
    project.commit(&[(SETTINGS, &allowing(2)), (TASKS, &hidden_task("make lint"))]);
    let tree = project.git(&["rev-parse", "HEAD^{tree}"]);
    project.git(&["update-ref", "refs/remotes/origin/main", &first]);
    let pushed = format!("refs/tags/files {tree} refs/tags/files {NO_COMMIT}\n");
    let done = saw(&project.sandbox, &project.repo, &["hook", "run", "pre-push", "origin", "https://example.invalid/repo.git"], Some(pushed.as_bytes()));
    assert_called_infected(&done);
}

#[test]
fn a_push_of_settings_and_tasks_no_commit_held_together_is_not_called_infected() {
    let project = Project::new("pairs-push-never");
    let first = project.git(&["rev-parse", "HEAD"]);
    project.commit(&[(SETTINGS, &allowing(2))]);
    project.commit(&[(SETTINGS, "")]);
    project.commit(&[(TASKS, &hidden_task("make lint"))]);
    for _ in 0..2 {
        assert_ne!(project.pushed(&first, true).code, Some(1));
        assert_ne!(project.pushed(NO_COMMIT, false).code, Some(1));
    }
}
