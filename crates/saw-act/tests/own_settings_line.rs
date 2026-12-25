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

/// Commit the tasks through a link to a file of the repository that holds this text. The folder keeps neither.
fn commit_linked_tasks(repository: &Repository, tasks: &str) -> String {
    commit_tasks_linked_to(repository, "../tools/t.json", tasks)
}

/// Commit a file `tools/t.json` with this text and the tasks through a link to a place. The folder keeps neither.
fn commit_tasks_linked_to(repository: &Repository, target: &str, tasks: &str) -> String {
    repository.git(&["config", "core.symlinks", "false"]);
    let link = repository.stored("blob", target);
    repository.write(&[("tools/t.json", tasks)]);
    repository.git(&["add", "-A"]);
    repository.git(&["update-index", "--add", "--cacheinfo", &format!("120000,{link},{TASKS}")]);
    repository.git(&["commit", "-q", "-m", "linked tasks"]);
    let linked = repository.git(&["rev-parse", "HEAD"]);
    repository.git(&["reset", "-q", "--hard"]);
    repository.git(&["rm", "-q", "-r", "--cached", TASKS]);
    std::fs::remove_file(repository.path.join(TASKS)).unwrap();
    linked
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

#[test]
fn own_settings_a_merge_first_brought_stay_when_a_worm_comes_later() {
    let repository = Repository::new("own-line-first-in-a-merge");
    commit(&repository, "start", &[("a.js", "1\n")]);
    let merge = repository.merge_with(&[(SETTINGS, &settings(2)), (TASKS, CLEAN_TASKS)]);
    let worm = commit(&repository, "worm", &[(TASKS, &task_file())]);
    let after = commit(&repository, "my tasks again", &[(TASKS, CLEAN_TASKS)]);
    assert_eq!(runs_tasks_after(&repository, &[merge, worm, after]), [true, false, true]);
}

#[test]
fn own_settings_a_merge_first_brought_stay_where_the_checkout_does_not_hold_them() {
    for deleted in [true, false] {
        let repository = Repository::new(&format!("own-line-merge-not-at-head-{deleted}"));
        commit(&repository, "start", &[("a.js", "1\n")]);
        repository.git(&["branch", "-q", "elsewhere"]);
        let merge = repository.merge_with(&[(SETTINGS, &settings(2)), (TASKS, CLEAN_TASKS)]);
        let worm = commit(&repository, "worm", &[(TASKS, &task_file())]);
        let after = commit(&repository, "my tasks again", &[(TASKS, CLEAN_TASKS)]);
        if deleted {
            repository.delete(SETTINGS);
        } else {
            repository.git(&["checkout", "-q", "elsewhere"]);
        }
        assert_eq!(runs_tasks_after(&repository, &[merge, worm, after]), [true, false, true], "deleted: {deleted}");
    }
}

#[test]
fn settings_a_merge_brought_with_malware_go_with_it() {
    let repository = Repository::new("own-line-merge-with-worm");
    commit(&repository, "start", &[("a.js", "1\n")]);
    repository.merge_with(&[(SETTINGS, &settings(2)), (TASKS, &task_file())]);
    commit(&repository, "my tasks", &[(TASKS, CLEAN_TASKS)]);
    repository.rewritten();
    assert!(!repository.files_at("main").contains(SETTINGS));
}

#[test]
fn own_settings_keep_their_line_before_they_went_and_came_back_with_a_worm() {
    for (name, gone) in [("deleted", None), ("off", Some("{\"editor.tabSize\": 2}\n"))] {
        let repository = Repository::new(&format!("own-line-came-back-{name}"));
        let mine = commit(&repository, "my settings and tasks", &[(SETTINGS, &settings(2)), (TASKS, CLEAN_TASKS)]);
        match gone {
            Some(text) => repository.commit("off", &[(SETTINGS, text)]),
            None => repository.delete(SETTINGS),
        }
        let worm = commit(&repository, "worm puts them back", &[(SETTINGS, &settings(2)), (TASKS, &task_file())]);
        let after = commit(&repository, "my tasks again", &[(TASKS, CLEAN_TASKS)]);
        assert_eq!(runs_tasks_after(&repository, &[mine, worm, after]), [true, false, false], "{name}");
    }
}

#[test]
fn a_branch_from_before_the_worm_stays_where_the_settings_went_and_came_back() {
    let repository = Repository::new("own-line-older-branch");
    commit(&repository, "start", &[("a.js", "1\n")]);
    let mine = commit(&repository, "my settings and tasks", &[(SETTINGS, &settings(2)), (TASKS, CLEAN_TASKS)]);
    repository.git(&["branch", "-q", "release"]);
    repository.delete(SETTINGS);
    repository.delete(TASKS);
    commit(&repository, "my settings again", &[(SETTINGS, &settings(2))]);
    commit(&repository, "worm", &[(TASKS, &task_file())]);
    repository.rewritten();
    assert_eq!(repository.git(&["rev-parse", "release"]), mine);
}

#[test]
fn own_settings_the_operator_brings_back_after_the_clean_up_keep_their_line() {
    for (name, gone) in [("deleted", None), ("off", Some("{\"editor.tabSize\": 2}\n"))] {
        let repository = Repository::new(&format!("own-line-restored-{name}"));
        let mine = commit(&repository, "my settings and tasks", &[(SETTINGS, &settings(2)), (TASKS, CLEAN_TASKS)]);
        commit(&repository, "worm", &[(TASKS, &task_file())]);
        match gone {
            Some(text) => repository.commit("off", &[(SETTINGS, text)]),
            None => repository.delete(SETTINGS),
        }
        commit(&repository, "my tasks again", &[(TASKS, CLEAN_TASKS)]);
        let restored = commit(&repository, "my settings again", &[(SETTINGS, &settings(2))]);
        assert_eq!(runs_tasks_after(&repository, &[mine, restored]), [true, true], "{name}");
    }
}

#[test]
fn a_branch_with_the_same_own_settings_stays_when_a_worm_changes_the_tasks_of_another() {
    let repository = Repository::new("own-line-on-two-branches");
    commit(&repository, "start", &[("a.js", "1\n")]);
    repository.git(&["checkout", "-q", "-b", "release"]);
    let release = commit(&repository, "my settings and tasks here too", &[(SETTINGS, &settings(2)), (TASKS, CLEAN_TASKS), ("b.js", "1\n")]);
    repository.git(&["checkout", "-q", "main"]);
    commit(&repository, "my settings and tasks", &[(SETTINGS, &settings(2)), (TASKS, CLEAN_TASKS)]);
    commit(&repository, "worm", &[(TASKS, &task_file())]);
    repository.rewritten();
    assert_eq!(repository.git(&["rev-parse", "release"]), release);
}

#[test]
fn own_settings_keep_their_line_when_they_clean_another_branch() {
    let repository = Repository::new("own-line-cleans-another-branch");
    commit(&repository, "start", &[("a.js", "1\n")]);
    repository.git(&["branch", "-q", "dev"]);
    let mine = commit(&repository, "my settings and tasks", &[(SETTINGS, &settings(2)), (TASKS, CLEAN_TASKS)]);
    repository.git(&["checkout", "-q", "dev"]);
    commit(&repository, "worm", &[(SETTINGS, &settings(8)), (TASKS, &task_file())]);
    repository.git(&["checkout", "-q", "main", "--", SETTINGS, TASKS]);
    commit(&repository, "both files from main", &[]);
    repository.rewritten();
    assert_eq!(repository.git(&["rev-parse", "main"]), mine);
}

#[test]
fn own_settings_keep_their_line_when_a_branch_without_malware_holds_a_copy_of_them() {
    let repository = Repository::new("own-line-copy-elsewhere");
    commit(&repository, "start", &[("a.js", "1\n")]);
    repository.git(&["checkout", "-q", "-b", "docs"]);
    commit(&repository, "the same settings, no tasks", &[(SETTINGS, &settings(2))]);
    repository.git(&["checkout", "-q", "main"]);
    let mine = commit(&repository, "my settings and tasks", &[(SETTINGS, &settings(2)), (TASKS, CLEAN_TASKS)]);
    repository.delete(SETTINGS);
    let worm = commit(&repository, "worm puts them back", &[(SETTINGS, &settings(2)), (TASKS, &task_file())]);
    assert_eq!(runs_tasks_after(&repository, &[mine, worm]), [true, false]);
}

#[test]
fn own_settings_keep_their_line_beside_a_link_that_leads_to_no_file_of_the_commit() {
    for target in ["../tools/none.json", "../../shared/tasks.json", "../tools"] {
        let repository = Repository::new(&format!("own-line-link-{}", target.len()));
        commit(&repository, "my settings and tasks", &[(SETTINGS, &settings(2)), (TASKS, CLEAN_TASKS)]);
        let linked = commit_tasks_linked_to(&repository, target, CLEAN_TASKS);
        let worm = commit(&repository, "worm", &[(TASKS, &task_file())]);
        assert_eq!(runs_tasks_after(&repository, &[linked, worm]), [true, false], "{target}");
    }
}

#[test]
fn settings_taken_from_the_worms_merge_lose_their_line_whichever_commit_is_older() {
    for taken_at in [1_000_000_000, 1_900_000_000] {
        let repository = Repository::new(&format!("own-line-taken-at-{taken_at}"));
        commit(&repository, "start", &[("a.js", "1\n")]);
        repository.git(&["branch", "-q", "before"]);
        repository.merge_with(&[(SETTINGS, &settings(2)), (TASKS, &task_file())]);
        repository.git(&["branch", "-q", "-m", "main", "hit"]);
        repository.git(&["checkout", "-q", "-b", "main", "before"]);
        commit(&repository, "the worm's settings", &[(SETTINGS, &settings(2)), (TASKS, CLEAN_TASKS)]);
        repository.date_last_commit(taken_at);
        repository.rewritten();
        assert!(!repository.text_at("main", SETTINGS).contains(autorun_line().trim()), "taken at {taken_at}");
    }
}

#[test]
fn own_settings_keep_their_line_whether_the_worms_branch_is_older_or_newer() {
    for (worm_at, mine_at) in [(1_700_000_100, 1_700_000_200), (1_700_000_200, 1_700_000_100)] {
        let repository = Repository::new(&format!("own-line-worm-at-{worm_at}"));
        commit(&repository, "my settings", &[(SETTINGS, &settings(2))]);
        let first = repository.date_last_commit(1_700_000_000);
        repository.git(&["checkout", "-q", "-b", "side"]);
        commit(&repository, "worm", &[(TASKS, &task_file())]);
        let worm = repository.date_last_commit(worm_at);
        repository.git(&["checkout", "-q", "main"]);
        commit(&repository, "my tasks", &[(TASKS, CLEAN_TASKS)]);
        let mine = repository.date_last_commit(mine_at);
        assert_eq!(repository.git(&["rev-parse", "side~1", "main~1"]), format!("{first}\n{first}"));
        assert_eq!(runs_tasks_after(&repository, &[worm, mine]), [false, true], "worm at {worm_at}, mine at {mine_at}");
    }
}

#[test]
fn own_settings_lose_their_line_beside_a_link_to_the_worms_tasks() {
    let repository = Repository::new("own-line-worms-link");
    commit(&repository, "my settings and tasks", &[(SETTINGS, &settings(2)), (TASKS, CLEAN_TASKS)]);
    let linked = commit_linked_tasks(&repository, &task_file());
    let worm = commit(&repository, "worm writes the tasks", &[(TASKS, &task_file())]);
    let after = commit(&repository, "my tasks again", &[(TASKS, CLEAN_TASKS)]);
    assert_eq!(runs_tasks_after(&repository, &[linked, worm, after]), [false, false, true]);
}

#[test]
fn own_settings_keep_their_line_beside_a_link_to_clean_tasks() {
    let repository = Repository::new("own-line-own-link");
    commit(&repository, "my settings and tasks", &[(SETTINGS, &settings(2)), (TASKS, CLEAN_TASKS)]);
    let before = commit_linked_tasks(&repository, CLEAN_TASKS);
    let worm = commit(&repository, "worm", &[(TASKS, &task_file())]);
    let after = commit_linked_tasks(&repository, CLEAN_TASKS);
    let last = commit(&repository, "no link", &[(TASKS, CLEAN_TASKS)]);
    assert_eq!(runs_tasks_after(&repository, &[before, worm, after, last]), [true, false, true, true]);
}

#[test]
fn own_settings_lose_their_line_beside_a_link_that_leads_to_the_worms_tasks_later() {
    let repository = Repository::new("own-line-link-stays");
    commit(&repository, "my settings and tasks", &[(SETTINGS, &settings(2)), (TASKS, CLEAN_TASKS)]);
    let mine = commit_linked_tasks(&repository, CLEAN_TASKS);
    let worm = commit_linked_tasks(&repository, &task_file());
    commit(&repository, "worm writes the tasks", &[(TASKS, &task_file())]);
    let after = commit(&repository, "my tasks again", &[(TASKS, CLEAN_TASKS)]);
    assert_eq!(runs_tasks_after(&repository, &[mine, worm, after]), [true, false, true]);
}

#[test]
fn a_tag_with_own_settings_beside_malware_no_branch_holds_is_named() {
    let hidden = ["{\"version\": \"2.0.0\", \"tasks\": [{\"label\": \"watch\", \"type\": \"shell\", \"hide\": true, \"command\": \"npm run watch\", \"runOptions\": {\"runOn\": \"folder", "Open\"}}]}\n"].concat();
    for is_cleaned in [true, false] {
        let repository = Repository::new(&format!("own-line-tag-elsewhere-{is_cleaned}"));
        commit(&repository, "my settings and tasks", &[(SETTINGS, &settings(2)), (TASKS, CLEAN_TASKS)]);
        repository.git(&["checkout", "-q", "--detach"]);
        let tagged = commit(&repository, "hidden task", &[(TASKS, &hidden)]);
        repository.git(&["tag", "kept", &tagged]);
        repository.git(&["checkout", "-q", "main"]);
        commit(&repository, "worm", &[(TASKS, &task_file())]);
        if is_cleaned {
            commit(&repository, "cleaned", &[(SETTINGS, "{\"editor.tabSize\": 2}\n"), (TASKS, CLEAN_TASKS)]);
        }
        let ready = repository.rewritten();
        let mut only_the_tag = vec!["rev-list", "--objects", "kept", "--not"];
        only_the_tag.extend(ready.delivered_tips.iter().map(String::as_str));
        let held = repository.git(&only_the_tag);
        assert!(held.lines().any(|line| ready.reported_oids.contains(line.split(' ').next().unwrap())), "cleaned: {is_cleaned}; {:?}", ready.leading_reasons);
    }
}
