//! Tests that `saw fix amend` repairs the file a link leads to in each commit and leaves the link.

#![cfg(unix)]

#[path = "support/amend_repository.rs"]
mod amend_repository;

use std::cell::RefCell;
use std::os::unix::fs::symlink;

use amend_repository::{Repository, agent_settings, autorun_line, named, task_file};
use saw_model::fix_report::cause::Cause;
use saw_model::fix_report::questions::{Answer, DeliveryAnswer, Question, REMOVE, Resolution, Resolver};

const CLEAN_TASKS: &str = "{\"version\": \"2.0.0\", \"tasks\": []}\n";
const BEHIND: &str = "tools/e/tasks.json";
const SETTINGS: &str = "tools/e/settings.json";

/// Make a repository whose first commit holds a file in the folder links lead to.
fn repository(label: &str) -> Repository {
    let repository = Repository::new(label);
    repository.commit("start", &[("tools/e/keep", "kept\n")]);
    repository
}

/// Make a link in the checkout, and the folder it stands in.
fn link(repository: &Repository, target: &str, at: &str) {
    let link = repository.path.join(at);
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    symlink(target, link).unwrap();
}

/// Commit some files with a link beside them.
fn commit_linked(repository: &Repository, target: &str, at: &str, files: &[(&str, &str)]) {
    link(repository, target, at);
    repository.commit("linked", files);
}

/// Give what each commit of the branch holds at a path, oldest first, None for no file there.
fn texts(repository: &Repository, path: &str) -> Vec<Option<String>> {
    let commits = repository.git(&["rev-list", "--reverse", "main"]);
    commits.lines().map(|commit| repository.files_at(commit).contains(path).then(|| repository.text_at(commit, path))).collect()
}

/// Tell for each commit of the branch whether it holds a file at a path.
fn is_there(repository: &Repository, path: &str) -> Vec<bool> {
    texts(repository, path).iter().map(Option::is_some).collect()
}

/// Give the reasons a rewrite is refused for.
fn refused_for(repository: &Repository) -> Vec<Cause> {
    repository.outcome().err().expect("rewritten").reasons.iter().map(|reason| reason.cause).collect()
}

#[test]
fn tasks_behind_a_linked_folder_leave_every_commit_and_the_link_stays() {
    for deleted_later in [false, true] {
        let repository = repository(&format!("amend-linked-folder-{deleted_later}"));
        commit_linked(&repository, "tools/e", ".vscode", &[(BEHIND, &task_file())]);
        if deleted_later {
            repository.delete(BEHIND);
        } else {
            repository.commit("later", &[("a.js", "1\n")]);
        }
        let ready = repository.rewritten();
        assert_eq!(is_there(&repository, BEHIND), [false; 3], "deleted later: {deleted_later}");
        assert_eq!(texts(&repository, ".vscode"), [None, Some("tools/e".into()), Some("tools/e".into())]);
        assert_eq!(is_there(&repository, "tools/e/keep"), [true; 3]);
        assert!(ready.unhandled.is_empty(), "{:?}", ready.unhandled);
    }
}

#[test]
fn tasks_behind_a_linked_file_leave_every_commit_and_the_link_stays() {
    for deleted_later in [false, true] {
        let repository = repository(&format!("amend-linked-file-{deleted_later}"));
        commit_linked(&repository, "../tools/t.json", ".vscode/tasks.json", &[("tools/t.json", &task_file())]);
        if deleted_later {
            repository.delete("tools/t.json");
        } else {
            repository.commit("later", &[("a.js", "1\n")]);
        }
        repository.rewritten();
        assert_eq!(is_there(&repository, "tools/t.json"), [false; 3], "deleted later: {deleted_later}");
        assert_eq!(is_there(&repository, ".vscode/tasks.json"), [false, true, true]);
    }
}

#[test]
fn tasks_behind_a_link_over_a_folder_no_commit_holds_leave_every_commit() {
    for (label, over, one_case) in [("missing", "node_modules", "false"), ("in-other-letters", "DIST", "false"), ("set-to-one-case", "DIST", "true")] {
        let repository = repository(&format!("amend-linked-over-{label}"));
        repository.git(&["config", "core.ignorecase", one_case]);
        link(&repository, "lib/deep", "dist");
        if repository.path.join(over).symlink_metadata().is_ok() {
            continue;
        }
        let harmless = [("lib/deep/keep", "1\n"), ("lib/tools/t.json", CLEAN_TASKS)];
        commit_linked(&repository, &format!("../{over}/../tools/t.json"), ".vscode/tasks.json", &[harmless[0], harmless[1], ("tools/t.json", &task_file())]);
        repository.rewritten();
        assert_eq!(is_there(&repository, "tools/t.json"), [false; 2], "{label}");
        assert_eq!((is_there(&repository, "lib/tools/t.json"), is_there(&repository, ".vscode/tasks.json")), (vec![false, true], vec![false, true]), "{label}");
    }
}

#[test]
fn a_harmless_file_stays_in_every_commit_when_an_ignored_folder_on_the_disk_leads_its_link_elsewhere() {
    let repository = repository("amend-linked-ignored-folder");
    let files = [(".gitignore", "node_modules\nout/\n"), ("tools/t.json", CLEAN_TASKS)];
    commit_linked(&repository, "../node_modules/../tools/t.json", ".vscode/tasks.json", &files);
    repository.write(&[("out/nm/x", "1\n"), ("out/tools/t.json", &task_file())]);
    link(&repository, "out/nm", "node_modules");
    _ = repository.outcome();
    assert_eq!(texts(&repository, "tools/t.json"), [None, Some(CLEAN_TASKS.trim_end().into())]);
}

#[test]
fn a_harmless_file_stays_in_every_commit_when_the_disk_opens_it_by_a_name_that_leads_to_malware_in_the_commit() {
    for harmless in ["b", "z"] {
        for change in ["renamed", "staged", "ignored"] {
            let repository = repository(&format!("amend-linked-twins-{harmless}-{change}"));
            let deep = format!("{harmless}/deep");
            link(&repository, &deep, "dist");
            if repository.path.join("DIST").symlink_metadata().is_ok() {
                return;
            }
            let own = format!("{harmless}/m/t.json");
            commit_linked(&repository, "../DIST/../m/t.json", ".vscode/tasks.json", &[(&format!("{deep}/keep"), "1\n"), ("m/t.json", &task_file()), (&own, CLEAN_TASKS)]);
            repository.commit("later", &[("a.js", "1\n")]);
            if change == "ignored" {
                repository.write(&[(".git/info/exclude", "DIST\n"), ("a.js", "2\n")]);
                link(&repository, &deep, "DIST");
            } else {
                repository.git(&["mv", "dist", "DIST"]);
            }
            if change == "renamed" {
                repository.git(&["reset", "-q"]);
            }
            repository.rewritten();
            assert_eq!((is_there(&repository, "m/t.json"), is_there(&repository, &own)), (vec![false; 3], vec![false, true, true]), "{harmless} {change}");
        }
    }
}

#[test]
fn each_file_with_your_own_settings_is_left_to_you_when_one_link_leads_to_two() {
    let repository = repository("amend-linked-two-own-settings");
    link(&repository, "b/deep", "dist");
    if repository.path.join("DIST").symlink_metadata().is_ok() {
        return;
    }
    let files = ["b/tools/t.json", "tools/t.json"];
    commit_linked(&repository, "../DIST/../tools/t.json", ".claude/settings.json", &[("b/deep/keep", "1\n"), (files[0], "{}\n"), (files[1], "{}\n")]);
    let own = agent_settings().replacen('{', "{\"model\": \"own\", ", 1);
    repository.commit("infected", &files.map(|file| (file, own.as_str())));
    repository.commit("later", &[("a.js", "1\n")]);
    let refused = repository.outcome().err().expect("rewritten");
    assert_eq!(refused.reasons.iter().map(|reason| (reason.cause, reason.detail.as_str())).collect::<Vec<_>>(), [(Cause::PayloadNeedsManualRecovery, "2")]);
    assert_eq!(files.map(|file| is_there(&repository, file)), [[false, true, true, true], [false, true, true, true]]);
}

#[test]
fn your_own_settings_the_last_commit_opens_by_another_spelling_are_left_to_you_as_through_a_direct_link() {
    let mut outcomes = Vec::new();
    for (label, target) in [("direct", "../b/tools/t.json"), ("other-spelling", "../DIST/../tools/t.json")] {
        let repository = repository(&format!("amend-linked-own-settings-{label}"));
        link(&repository, "b/deep", "dist");
        if repository.path.join("DIST").symlink_metadata().is_ok() {
            return;
        }
        commit_linked(&repository, target, ".claude/settings.json", &[("b/deep/keep", "1\n"), ("b/tools/t.json", "{}\n"), ("tools/t.json", "{}\n")]);
        let own = agent_settings().replacen('{', "{\"model\": \"own\", ", 1);
        repository.commit("infected", &[("b/tools/t.json", own.as_str())]);
        repository.commit("worm", &[("app/.vscode/tasks.json", &task_file())]);
        let named: Vec<bool> = repository.rewritten().unhandled.iter().map(|name| name.starts_with("b/tools/t.json")).collect();
        outcomes.push((named, is_there(&repository, "b/tools/t.json"), is_there(&repository, "app/.vscode/tasks.json")));
    }
    assert_eq!(outcomes[1], outcomes[0]);
    assert_eq!(outcomes[0], (vec![true], vec![false, true, true, true], vec![false, false, false, false]));
}

#[test]
fn your_own_settings_by_another_spelling_leave_the_past_commits_once_the_last_commit_no_longer_opens_them() {
    for ending in ["link-removed", "file-cleaned"] {
        let repository = repository(&format!("amend-linked-own-settings-past-{ending}"));
        link(&repository, "b/deep", "dist");
        if repository.path.join("DIST").symlink_metadata().is_ok() {
            return;
        }
        commit_linked(&repository, "../DIST/../tools/t.json", ".claude/settings.json", &[("b/deep/keep", "1\n"), ("b/tools/t.json", "{}\n"), ("tools/t.json", "{}\n")]);
        let own = agent_settings().replacen('{', "{\"model\": \"own\", ", 1);
        repository.commit("infected", &[("b/tools/t.json", own.as_str())]);
        repository.commit("worm", &[("app/.vscode/tasks.json", &task_file())]);
        if ending == "link-removed" {
            repository.delete(".claude/settings.json");
        } else {
            repository.commit("cleaned", &[("b/tools/t.json", "{}\n")]);
        }
        let ready = repository.rewritten();
        assert!(ready.unhandled.is_empty(), "{ending}: {:?}", ready.unhandled);
        let held: Vec<Option<bool>> = texts(&repository, "b/tools/t.json").iter().map(|text| text.as_ref().map(|text| text.contains("\"own\""))).collect();
        let last = if ending == "link-removed" { None } else { Some(false) };
        assert_eq!(held, [None, Some(false), None, None, last], "{ending}");
    }
}

#[test]
fn a_link_with_two_ends_stays_when_an_uncommitted_edit_or_an_accepted_file_alone_is_infected() {
    for case in ["edited", "accepted"] {
        let repository = repository(&format!("amend-linked-two-ends-{case}"));
        link(&repository, "b/deep", "dist");
        if repository.path.join("DIST").symlink_metadata().is_ok() {
            return;
        }
        let committed = if case == "accepted" { task_file() } else { CLEAN_TASKS.to_string() };
        commit_linked(&repository, "../DIST/../m/t.json", ".vscode/tasks.json", &[("b/deep/keep", "1\n"), ("b/m/t.json", CLEAN_TASKS), ("m/t.json", &committed)]);
        repository.write(&[("m/t.json", &task_file())]);
        let accepted = ["allowlist:\n  - signature: vscode-task-", "runs-font\n    path_glob: 'm/t.json'\n"].concat();
        let refused = repository.outcome_under(if case == "accepted" { &accepted } else { "{}\n" }).err();
        let reasons: Vec<Cause> = refused.unwrap_or_else(|| panic!("{case}: rewritten")).reasons.iter().map(|reason| reason.cause).collect();
        assert_eq!(reasons, [if case == "accepted" { Cause::PayloadNeedsManualRecovery } else { Cause::PayloadOnlyUncommitted }], "{case}");
        assert_eq!(is_there(&repository, ".vscode/tasks.json"), [false, true], "{case}");
    }
}

#[test]
fn own_tasks_behind_a_linked_folder_stay_where_no_malware_replaced_them() {
    let repository = repository("amend-linked-own-tasks");
    commit_linked(&repository, "tools/e", ".vscode", &[(BEHIND, CLEAN_TASKS)]);
    repository.commit("worm", &[(BEHIND, &task_file())]);
    repository.commit("mine again", &[(BEHIND, CLEAN_TASKS)]);
    repository.rewritten();
    let held = texts(&repository, BEHIND);
    assert_eq!((held[1].as_deref(), held[3].as_deref()), (Some(CLEAN_TASKS.trim_end()), Some(CLEAN_TASKS.trim_end())));
    assert!(held[2].as_deref().is_none_or(|text| text != task_file().trim_end()));
}

#[test]
fn own_settings_behind_a_linked_folder_lose_their_line_only_beside_malware() {
    for worm_stays in [false, true] {
        let repository = repository(&format!("amend-linked-settings-{worm_stays}"));
        let settings = |size: usize| format!("{{\n{}  \"editor.tabSize\": {size}\n}}\n", autorun_line());
        commit_linked(&repository, "tools/e", ".vscode", &[(SETTINGS, &settings(2)), (BEHIND, CLEAN_TASKS)]);
        repository.commit("worm", &[(BEHIND, &task_file())]);
        if worm_stays {
            repository.commit("next settings", &[(SETTINGS, &settings(8))]);
        } else {
            repository.commit("mine again", &[(BEHIND, CLEAN_TASKS)]);
        }
        repository.rewritten();
        let held: Vec<bool> = texts(&repository, SETTINGS).into_iter().flatten().map(|text| text.contains(autorun_line().trim())).collect();
        assert_eq!(held, [true, false, !worm_stays], "worm stays: {worm_stays}");
        assert!(texts(&repository, SETTINGS).into_iter().flatten().all(|text| text.contains("editor.tabSize")));
    }
}

#[test]
fn tasks_a_link_no_longer_leads_to_leave_every_commit() {
    let repository = repository("amend-link-gone");
    commit_linked(&repository, "tools/e", ".vscode", &[(BEHIND, &task_file())]);
    repository.delete(".vscode");
    repository.rewritten();
    assert_eq!(is_there(&repository, BEHIND), [false; 3]);
}

#[test]
fn a_link_made_after_the_file_was_cleaned_is_no_payload() {
    let repository = repository("amend-link-after");
    repository.commit("worm", &[(BEHIND, &task_file())]);
    repository.commit("cleaned", &[(BEHIND, CLEAN_TASKS)]);
    commit_linked(&repository, "tools/e", ".vscode", &[("a.js", "1\n")]);
    let before = repository.git(&["rev-parse", "main"]);
    assert_eq!(refused_for(&repository), [Cause::NoConfirmedPayload]);
    assert_eq!(repository.git(&["rev-parse", "main"]), before);
}

#[test]
fn a_payload_behind_a_link_and_an_ordinary_one_leave_in_one_rewrite() {
    let repository = repository("amend-linked-beside");
    commit_linked(&repository, "tools/e", ".vscode", &[(BEHIND, &task_file())]);
    repository.commit("another", &[("app/.vscode/tasks.json", &task_file())]);
    repository.rewritten();
    assert_eq!(repository.files_at("main"), named(&[".vscode", "tools/e/keep"]));
    assert_eq!(is_there(&repository, BEHIND), [false; 3]);
}

#[test]
fn a_file_the_allowlist_names_behind_a_link_stays_in_every_commit_and_is_named() {
    for deleted_later in [false, true] {
        let repository = repository(&format!("amend-linked-allowlisted-{deleted_later}"));
        commit_linked(&repository, "tools/e", ".vscode", &[(BEHIND, &task_file()), ("app/.vscode/tasks.json", &task_file().replace("eslint-check", "lint"))]);
        repository.commit("another version", &[(BEHIND, &task_file().replace("2.0.0", "2.0.1"))]);
        if deleted_later {
            repository.delete(BEHIND);
        }
        let allowed = ["allowlist:\n  - signature: vscode-task-", "runs-font\n    path_glob: 'tools/e/*'\n"].concat();
        let ready = repository.outcome_under(&allowed).unwrap_or_else(|refusal| panic!("refused: {:?}", refusal.reasons));
        let held = if deleted_later { vec![false, true, true, false] } else { vec![false, true, true] };
        assert_eq!(is_there(&repository, BEHIND), held, "deleted later: {deleted_later}");
        assert!(is_there(&repository, "app/.vscode/tasks.json").iter().all(|there| !there));
        assert!(ready.unhandled.iter().any(|left| left.starts_with(BEHIND)), "{:?}", ready.unhandled);
    }
}

#[test]
fn a_rule_that_accepts_something_else_at_the_file_behind_a_link_keeps_no_payload() {
    let runs_font = ["vscode-task-", "runs-font"].concat();
    let rules = ["  - signature: another-one\n    path_glob: 'tools/e/*'\n".to_string(), format!("  - signature: {runs_font}\n    path_glob: 'tools/e/*'\n    evidence: 'something else'\n"), "  - path_glob: 'tools/e/*'\n".to_string()];
    for (at, rule) in rules.iter().enumerate() {
        let repository = repository(&format!("amend-linked-other-rule-{at}"));
        commit_linked(&repository, "tools/e", ".vscode", &[(BEHIND, &task_file())]);
        repository.commit("later", &[("a.js", "1\n")]);
        let ready = repository.outcome_under(&format!("allowlist:\n{rule}")).unwrap_or_else(|refusal| panic!("{rule} refused: {:?}", refusal.reasons));
        assert_eq!((is_there(&repository, BEHIND), ready.unhandled), (vec![false; 3], Vec::new()), "{rule}");
    }
}

#[test]
fn a_copy_the_allowlist_accepts_stays_where_the_same_content_elsewhere_leaves() {
    let copy = "tools/f/tasks.json";
    let allowed = ["allowlist:\n  - signature: vscode-task-", "runs-font\n    path_glob: 'tools/f/*'\n"].concat();
    for (at, linked_copy) in [true, false].into_iter().enumerate() {
        let repository = repository(&format!("amend-linked-accepted-copy-{at}"));
        if linked_copy {
            link(&repository, "../tools/f", "app/.vscode");
        }
        commit_linked(&repository, "tools/e", ".vscode", &[(BEHIND, &task_file()), (copy, &task_file())]);
        repository.commit("later", &[("a.js", "1\n")]);
        repository.outcome_under(&allowed).unwrap_or_else(|refusal| panic!("refused: {:?}", refusal.reasons));
        assert_eq!((is_there(&repository, BEHIND), is_there(&repository, copy)), (vec![false; 3], vec![false, true, true]), "a link to the copy: {linked_copy}");
    }
}

#[test]
fn a_clean_file_whose_uncommitted_edit_alone_is_infected_stays_in_every_commit() {
    for (at, file) in [BEHIND, "app/.vscode/tasks.json"].into_iter().enumerate() {
        let repository = repository(&format!("amend-linked-edit-{at}"));
        commit_linked(&repository, "tools/e", ".vscode", &[(BEHIND, CLEAN_TASKS), (file, CLEAN_TASKS)]);
        repository.commit("later", &[("a.js", "1\n")]);
        let before = repository.git(&["rev-parse", "main"]);
        repository.write(&[(file, &task_file())]);
        assert_eq!(refused_for(&repository), [Cause::PayloadOnlyUncommitted], "{file}");
        assert_eq!((is_there(&repository, file), repository.git(&["rev-parse", "main"])), (vec![false, true, true], before), "{file}");
    }
}

#[test]
fn own_settings_in_every_commit_stay_beside_tasks_infected_only_by_an_uncommitted_edit() {
    for (at, target) in [Some("tools/e"), None].into_iter().enumerate() {
        let folder = target.unwrap_or(".vscode");
        let (tasks, settings) = (format!("{folder}/tasks.json"), format!("{folder}/settings.json"));
        let repository = repository(&format!("amend-linked-own-settings-{at}"));
        if let Some(target) = target {
            link(&repository, target, ".vscode");
        }
        repository.commit("own", &[(&settings, &format!("{{\n{}  \"editor.tabSize\": 2\n}}\n", autorun_line())), (&tasks, CLEAN_TASKS)]);
        repository.commit("later", &[("a.js", "1\n")]);
        let before = repository.git(&["rev-parse", "main"]);
        repository.write(&[(&tasks, &task_file())]);
        assert_eq!(refused_for(&repository), [Cause::PayloadOnlyUncommitted], "{folder}");
        assert_eq!(repository.git(&["rev-parse", "main"]), before, "{folder}");
    }
}

#[test]
fn a_committed_file_git_writes_out_infected_is_not_called_uncommitted_beside_another_change() {
    for (at, (file, target)) in [(BEHIND, Some("tools/e")), (".vscode/tasks.json", None)].into_iter().enumerate() {
        let repository = repository(&format!("amend-linked-filter-{at}"));
        for step in ["clean", "smudge"] {
            repository.git(&["config", &format!("filter.turned.{step}"), "tr 'A-Za-z' 'N-ZA-Mn-za-m'"]);
        }
        repository.commit("filter", &[(".gitattributes", &format!("{file} filter=turned\n"))]);
        if let Some(target) = target {
            link(&repository, target, ".vscode");
        }
        repository.commit("stored turned", &[(file, &task_file()), ("a.js", "1\n")]);
        assert_ne!(repository.text_at("HEAD", file), task_file().trim_end());
        repository.write(&[("a.js", "2\n")]);
        assert!(!refused_for(&repository).contains(&Cause::PayloadOnlyUncommitted), "{file}");
    }
}

#[test]
fn a_committed_hook_that_runs_a_payload_is_not_called_uncommitted_beside_another_change() {
    let repository = repository("amend-committed-hook");
    let task: serde_json::Value = serde_json::from_str(&task_file()).unwrap();
    let payload = task["tasks"][0]["command"].as_str().unwrap().to_string();
    repository.write(&[(".githooks/readme", "hooks\n")]);
    saw_platform::sandbox::plant_program(repository.path.join(".githooks/pre-commit"), format!("#!/bin/sh\n{payload}\n"), 0o755).unwrap();
    repository.commit("hook", &[("a.js", "1\n")]);
    repository.git(&["config", "core.hooksPath", ".githooks"]);
    let clean_folder = refused_for(&repository);
    repository.write(&[("a.js", "2\n")]);
    assert_eq!(refused_for(&repository), clean_folder);
    assert!(!clean_folder.contains(&Cause::PayloadOnlyUncommitted), "{clean_folder:?}");
}

#[test]
fn a_file_taken_out_for_one_link_is_not_left_to_recover_for_another() {
    let (tasks, settings) = (task_file(), agent_settings());
    let both = [tasks.trim_end().strip_suffix('}').unwrap(), ", ", settings.trim_start().strip_prefix('{').unwrap()].concat();
    for (at, signature) in [["vscode-task-", "runs-font"].concat(), ["claude-hook-", "runs-payload"].concat()].iter().enumerate() {
        let repository = repository(&format!("amend-linked-two-uses-{at}"));
        commit_linked(&repository, "../x.json", ".vscode/tasks.json", &[("x.json", &both)]);
        commit_linked(&repository, "../x.json", ".claude/settings.json", &[("a.js", "1\n")]);
        repository.commit("cleaned", &[("x.json", "{}\n")]);
        let ready = repository.outcome_under(&format!("allowlist:\n  - signature: {signature}\n    path_glob: 'x.json'\n")).unwrap_or_else(|refusal| panic!("{signature} refused: {:?}", refusal.reasons));
        assert_eq!((is_there(&repository, "x.json"), ready.unhandled), (vec![false, false, false, true], Vec::new()), "{signature}");
    }
}

/// Answers every question about a file with its removal, keeping the paths asked about.
#[derive(Default)]
struct RemovesEach {
    asked: Vec<String>,
}

impl Resolver for RemovesEach {
    fn resolve(&mut self, question: &Question) -> Answer {
        let Question::Finding(item) = question else { return Answer::Delivery(DeliveryAnswer::default()) };
        self.asked.push(item.path.with_surrogates_replaced());
        Answer::Finding(Resolution { action: REMOVE.into(), ..Resolution::default() })
    }
}

#[test]
fn settings_behind_a_link_are_asked_about_by_the_file_and_leave_when_told_to() {
    let repository = repository("amend-linked-asked");
    commit_linked(&repository, "tools/c", ".claude", &[("tools/c/settings.json", "{\"hooks\": {}}\n")]);
    repository.commit("worm", &[("tools/c/settings.json", &agent_settings())]);
    repository.commit("later", &[("a.js", "1\n")]);
    let operator = RefCell::new(RemovesEach::default());
    repository.outcome_with("{}\n", Some(&operator)).unwrap_or_else(|refusal| panic!("refused: {:?}", refusal.reasons));
    assert_eq!(operator.into_inner().asked, ["tools/c/settings.json"]);
    assert!(texts(&repository, "tools/c/settings.json").into_iter().flatten().all(|text| text != agent_settings().trim_end()));
    assert_eq!(texts(&repository, ".claude")[1..], [Some("tools/c".into()), Some("tools/c".into()), Some("tools/c".into())]);
}

#[test]
fn malware_a_name_had_through_a_link_leaves_with_the_malware_later_stored_at_it() {
    for (at, tasks) in [task_file(), task_file().replace("eslint-check", "lint")].into_iter().enumerate() {
        let repository = repository(&format!("amend-linked-then-stored-{at}"));
        commit_linked(&repository, "../tools/t.json", ".vscode/tasks.json", &[("tools/t.json", &task_file())]);
        repository.delete(".vscode/tasks.json");
        repository.commit("stored", &[(".vscode/tasks.json", &tasks)]);
        repository.rewritten();
        assert_eq!((is_there(&repository, "tools/t.json"), is_there(&repository, ".vscode/tasks.json")), (vec![false; 4], vec![false, true, false, false]), "{at}");
    }
}

#[test]
fn a_tag_that_alone_holds_tasks_behind_a_link_is_named() {
    let repository = repository("amend-linked-tag");
    repository.git(&["checkout", "-q", "--detach"]);
    commit_linked(&repository, "tools/e", ".vscode", &[(BEHIND, &task_file())]);
    repository.git(&["tag", "kept"]);
    repository.git(&["checkout", "-q", "main"]);
    assert_eq!(refused_for(&repository), [Cause::PayloadReachableFromOtherRefs]);
}
