//! `saw fix amend` where other paths hold the content of a file it takes out: which copies go, which stay and what is named.
#![cfg(unix)]

#[path = "support/amend_repository.rs"]
mod amend_repository;

use std::collections::BTreeSet;

use amend_repository::{Repository, loader_line, named, task_file};
use saw_act::amend::rewrite::ReadyToDeliver;
use saw_model::fix_report::cause::Cause;

const HARNESS: &str = ".vscode/tasks.json";
const COPY: &str = "docs/sample.txt";
const OWN: &str = "src/app.js";
const WRONG_NAME: &str = "assets/logo.png";

/// Give the files the run says still hold the content of a file taken out.
fn named_as_left(ready: &ReadyToDeliver) -> Vec<String> {
    ready.leading_reasons.iter().filter(|reason| reason.cause == Cause::SameContentRemains).map(|reason| reason.detail.clone()).collect()
}

/// Every path the commits of a branch wrote or deleted.
fn paths_in(repository: &Repository, branch: &str) -> BTreeSet<String> {
    repository.git(&["log", "--format=", "--name-only", branch]).lines().map(String::from).collect()
}

/// The operator's own code.
fn own_code() -> String {
    (0..12).map(|at| format!("export function total{at}(items) {{ return items.length + {at}; }}\n")).collect()
}

/// A font file that holds a script, with its path.
fn script_font() -> (String, String) {
    (["public/fonts/fa-solid-", "400.woff2"].concat(), ["(function(){", &loader_line(), "})();\n"].concat())
}

/// A repository whose past commits added the harness and copied it, the harness deleted after.
fn harness_copied(label: &str) -> Repository {
    let repository = Repository::new(label);
    repository.commit("start", &[("readme.md", "hello\n")]);
    repository.commit("harness", &[(HARNESS, &task_file())]);
    repository.commit("copy", &[(COPY, &task_file()), ("docs/notes.md", "my notes\n")]);
    repository.delete(HARNESS);
    repository
}

#[test]
fn a_copy_of_deleted_malware_stays_and_is_named_with_its_branch() {
    let repository = harness_copied("amend-copy-held");
    let ready = repository.rewritten();
    assert!(!paths_in(&repository, "main").contains(HARNESS));
    assert!(repository.files_at("main").contains(COPY));
    assert_eq!(named_as_left(&ready), [format!("{COPY} on main")]);
    assert_eq!(ready.removed, [HARNESS]);
}

#[test]
fn a_copy_deleted_since_is_named_in_past_commits() {
    let repository = harness_copied("amend-copy-deleted");
    repository.delete(COPY);
    let ready = repository.rewritten();
    assert_eq!(named_as_left(&ready), [format!("{COPY} in past commits")]);
    assert!(!paths_in(&repository, "main").contains(HARNESS));
}

#[test]
fn a_copy_on_two_branches_is_named_once() {
    let repository = harness_copied("amend-copy-two-branches");
    repository.git(&["branch", "kept"]);
    assert_eq!(named_as_left(&repository.rewritten()), [format!("{COPY} on kept and 1 more")]);
}

#[test]
fn a_copy_older_than_what_can_be_rewritten_stops_no_rewrite() {
    let repository = Repository::new("amend-copy-older");
    repository.commit("start", &[("readme.md", "hello\n")]);
    repository.commit("copy", &[(COPY, &task_file())]);
    repository.commit_with_a_note("records more than saw writes");
    repository.commit("harness", &[(HARNESS, &task_file())]);
    repository.delete(HARNESS);
    let ready = repository.rewritten();
    assert!(!paths_in(&repository, "main").contains(HARNESS));
    assert_eq!(named_as_left(&ready), [format!("{COPY} on main")]);
}

#[test]
fn a_copy_the_scan_names_is_named_once() {
    let (font, script) = script_font();
    let repository = Repository::new("amend-copy-named");
    repository.commit("start", &[("readme.md", "hello\n")]);
    repository.commit("font", &[(&font, &script)]);
    repository.commit("copy", &[(COPY, &script)]);
    repository.delete(&font);
    let ready = repository.rewritten();
    assert_eq!(ready.unhandled, [COPY]);
    assert_eq!(named_as_left(&ready), Vec::<String>::new());
    assert!(!paths_in(&repository, "main").contains(&font));
}

#[test]
fn a_copy_made_from_malware_still_there_goes_with_it() {
    let repository = Repository::new("amend-copy-current");
    repository.commit("start", &[("readme.md", "hello\n")]);
    repository.commit("harness", &[(HARNESS, &task_file())]);
    repository.commit("copy", &[(COPY, &task_file())]);
    let ready = repository.rewritten();
    assert_eq!(repository.files_at("main"), named(&["readme.md"]));
    assert_eq!(paths_in(&repository, "main"), named(&["readme.md"]));
    assert_eq!(named_as_left(&ready), Vec::<String>::new());
}

#[test]
fn an_earlier_name_of_malware_still_there_goes_with_it() {
    let repository = Repository::new("amend-copy-renamed");
    repository.commit("start", &[("readme.md", "hello\n")]);
    repository.commit("under another name", &[(COPY, &task_file())]);
    repository.git(&["rm", "-q", COPY]);
    repository.commit("renamed", &[(HARNESS, &task_file())]);
    let ready = repository.rewritten();
    assert_eq!(paths_in(&repository, "main"), named(&["readme.md"]));
    assert_eq!(named_as_left(&ready), Vec::<String>::new());
}

/// Rewrite a history where the operator's code was also saved under an image's name.
fn own_code_under_a_wrong_name(label: &str, still_there: bool, edited: bool) -> (Repository, Box<ReadyToDeliver>) {
    let repository = Repository::new(label);
    repository.commit("start", &[(OWN, &own_code())]);
    repository.commit("wrong copy", &[(WRONG_NAME, &own_code())]);
    if edited {
        repository.commit("edit", &[(OWN, "export const none = 0;\n")]);
    }
    if !still_there {
        repository.delete(WRONG_NAME);
    }
    repository.commit("later", &[("later.txt", "more\n")]);
    let ready = repository.rewritten();
    (repository, ready)
}

#[test]
fn the_operators_own_file_stays_in_every_commit() {
    for (at, (still_there, edited)) in [(false, false), (true, false), (false, true), (true, true)].into_iter().enumerate() {
        let (repository, ready) = own_code_under_a_wrong_name(&format!("amend-own-file-{at}"), still_there, edited);
        let case = format!("still there: {still_there}, edited: {edited}");
        assert_eq!(repository.files_at("main"), named(&[OWN, "later.txt"]), "{case}");
        let commits = repository.git(&["rev-list", "main"]);
        assert!(commits.lines().all(|commit| repository.files_at(commit).contains(OWN)), "{case}");
        assert!(!paths_in(&repository, "main").contains(WRONG_NAME), "{case}");
        let place = if edited { "in past commits" } else { "on main" };
        assert_eq!(named_as_left(&ready), [format!("{OWN} {place}")], "{case}");
    }
}

#[test]
fn the_operators_own_file_stays_after_it_moved() {
    for (at, moved_to) in ["lib/app.js", "web/app.js"].into_iter().enumerate() {
        let repository = Repository::new(&format!("amend-own-file-moved-{at}"));
        repository.commit("start", &[(OWN, &own_code())]);
        repository.commit("wrong copy", &[(WRONG_NAME, &own_code())]);
        repository.git(&["rm", "-q", OWN]);
        repository.commit("moved", &[(moved_to, &own_code())]);
        repository.commit("copied again", &[("copy/app.js", &own_code())]);
        let ready = repository.rewritten();
        assert_eq!(repository.files_at("main"), named(&["copy/app.js", moved_to]));
        let mut places = ["copy/app.js on main".to_string(), format!("{moved_to} on main"), format!("{OWN} in past commits")];
        places.sort();
        assert_eq!(named_as_left(&ready), [places.join(", ")]);
    }
}

#[test]
fn a_copy_of_malware_that_first_had_another_malware_name_goes_with_it() {
    let (font, script) = script_font();
    let first = font.replace("solid", "brands");
    let repository = Repository::new("amend-copy-second-name");
    repository.commit("start", &[("readme.md", "hello\n")]);
    repository.commit("first name", &[(&first, &script)]);
    repository.commit("copy", &[("notes.bin", &script)]);
    repository.git(&["rm", "-q", &first]);
    repository.commit("second name", &[(&font, &script)]);
    let ready = repository.rewritten();
    assert_eq!(paths_in(&repository, "main"), named(&["readme.md"]));
    assert_eq!(named_as_left(&ready), Vec::<String>::new());
}

#[test]
fn a_copy_of_malware_a_merge_brought_goes_with_it() {
    let repository = Repository::new("amend-copy-merge");
    repository.commit("start", &[("readme.md", "hello\n")]);
    repository.merge_with(&[(HARNESS, &task_file())]);
    repository.commit("copy", &[(COPY, &task_file())]);
    repository.commit("nested", &[("app/.vscode/tasks.json", &task_file())]);
    let ready = repository.rewritten();
    assert_eq!(repository.files_at("main"), named(&["main.txt", "readme.md", "side.txt"]));
    assert_eq!(named_as_left(&ready), Vec::<String>::new());
}

#[test]
fn the_operators_own_file_stays_beside_malware_a_merge_brought() {
    let repository = Repository::new("amend-own-file-merge");
    repository.commit("start", &[(OWN, &own_code())]);
    repository.merge_with(&[(WRONG_NAME, &own_code())]);
    repository.commit("another", &[("assets/icon.png", &own_code())]);
    let ready = repository.rewritten();
    assert_eq!(repository.files_at("main"), named(&["main.txt", "side.txt", OWN]));
    assert_eq!(named_as_left(&ready), [format!("{OWN} on main")]);
}

#[test]
fn a_path_that_held_two_malware_files_is_named_for_the_one_left() {
    let (font, script) = script_font();
    let repository = Repository::new("amend-copy-two-files");
    repository.commit("start", &[("readme.md", "hello\n")]);
    repository.commit("font", &[(&font, &script)]);
    repository.commit("harness", &[(HARNESS, &task_file())]);
    repository.commit("copy the harness", &[(COPY, &task_file())]);
    repository.delete(HARNESS);
    repository.delete(COPY);
    repository.commit("copy the font there", &[(COPY, &script)]);
    repository.commit("more", &[("later.txt", "more\n")]);
    let ready = repository.rewritten();
    assert_eq!(repository.files_at("main"), named(&["later.txt", "readme.md"]));
    assert_eq!(named_as_left(&ready), [format!("{COPY} in past commits")]);
}

#[test]
fn malware_on_another_branch_goes_though_your_own_file_has_its_content() {
    let repository = Repository::new("amend-own-file-other-branch");
    repository.commit("start", &[(COPY, &task_file())]);
    repository.git(&["branch", "dev"]);
    repository.merge_with(&[(HARNESS, &task_file())]);
    repository.commit("nested", &[("app/.vscode/tasks.json", &task_file())]);
    repository.git(&["checkout", "-q", "dev"]);
    repository.commit("on dev", &[(HARNESS, &task_file())]);
    repository.git(&["checkout", "-q", "main"]);
    let ready = repository.rewritten();
    for branch in ["main", "dev"] {
        assert!(!paths_in(&repository, branch).contains(HARNESS), "{branch}");
        assert!(repository.files_at(branch).contains(COPY), "{branch}");
    }
    assert_eq!(named_as_left(&ready), [format!("{COPY} on dev and 1 more")]);
}

#[test]
fn malware_added_deleted_and_merged_back_leaves_every_commit() {
    let repository = Repository::new("amend-own-file-merged-back");
    repository.commit("start", &[(COPY, &task_file())]);
    repository.commit("harness", &[(HARNESS, &task_file())]);
    repository.delete(HARNESS);
    repository.merge_with(&[(HARNESS, &task_file())]);
    repository.commit("nested", &[("app/.vscode/tasks.json", &task_file())]);
    let ready = repository.rewritten();
    assert!(!paths_in(&repository, "main").iter().any(|path| path.ends_with("tasks.json")));
    assert_eq!(named_as_left(&ready), [format!("{COPY} on main")]);
}

/// A branch the rewrite sets aside, its last commit holding a copy of what is taken out.
fn copied_on_a_branch_set_aside(repository: &Repository, text: &str) {
    repository.git(&["checkout", "-q", "dev"]);
    repository.commit("copy", &[("lib/only-dev.js", text)]);
    repository.commit_with_a_note("records more than saw writes");
    repository.git(&["checkout", "-q", "main"]);
}

#[test]
fn a_copy_on_a_branch_set_aside_is_named_with_it() {
    let own = Repository::new("amend-copy-set-aside");
    own.commit("start", &[(OWN, &own_code())]);
    own.commit("wrong copy", &[(WRONG_NAME, &own_code())]);
    own.git(&["branch", "dev"]);
    own.commit("later", &[("later.txt", "more\n")]);
    copied_on_a_branch_set_aside(&own, &own_code());
    assert_eq!(named_as_left(&own.rewritten()), [format!("{WRONG_NAME} on dev, lib/only-dev.js on dev, {OWN} on dev and 1 more")]);

    let past = Repository::new("amend-copy-set-aside-past");
    past.commit("start", &[("readme.md", "hello\n")]);
    past.commit("harness", &[(HARNESS, &task_file())]);
    past.git(&["branch", "dev"]);
    past.delete(HARNESS);
    copied_on_a_branch_set_aside(&past, &task_file());
    assert_eq!(named_as_left(&past.rewritten()), [format!("{HARNESS} on dev, lib/only-dev.js on dev")]);
}

#[test]
fn a_file_as_old_as_the_malware_stays_in_a_clone_without_its_whole_history() {
    let repository = Repository::new("amend-own-file-shallow");
    repository.commit("start", &[(OWN, &own_code())]);
    repository.commit("wrong copy", &[(WRONG_NAME, &own_code())]);
    repository.commit("later", &[("later.txt", "more\n")]);
    repository.forget_history_before("HEAD~1");
    let ready = repository.rewritten();
    assert_eq!(repository.files_at("main"), named(&["later.txt", OWN]));
    assert_eq!(named_as_left(&ready), [format!("{OWN} on main")]);
}

#[test]
fn a_file_edited_as_it_moved_is_named_under_the_name_that_held_the_content() {
    let repository = Repository::new("amend-own-file-edited-as-it-moved");
    repository.commit("start", &[(OWN, &own_code())]);
    repository.commit("wrong copy", &[(WRONG_NAME, &own_code())]);
    repository.git(&["rm", "-q", OWN]);
    repository.commit("moved", &[("web/app.js", &(own_code() + "export const more = 1;\n"))]);
    let ready = repository.rewritten();
    assert!(!paths_in(&repository, "main").contains(WRONG_NAME));
    assert!(paths_in(&repository, "main").contains(OWN));
    assert_eq!(named_as_left(&ready), [format!("{OWN} in past commits")]);
}

/// Give the refusal of a rewrite, or the commits of `branch` that still hold the harness.
fn refusal_or_what_is_left(repository: &Repository, branch: &str) -> Result<usize, String> {
    let harness = repository.stored("blob", &task_file());
    repository.outcome().map_err(|refusal| format!("{:?}", refusal.reasons))?;
    let commits = repository.git(&["rev-list", branch]);
    Ok(commits.lines().filter(|commit| repository.git(&["ls-tree", commit, HARNESS]).contains(&harness)).count())
}

#[test]
fn malware_at_a_path_that_also_held_your_own_text_is_taken_out() {
    let repository = Repository::new("amend-own-file-varied");
    repository.commit("start", &[(COPY, &task_file()), (HARNESS, "{}\n")]);
    repository.commit("harness", &[(HARNESS, &task_file())]);
    repository.commit("own again", &[(HARNESS, "{ }\n")]);
    repository.commit("nested", &[("app/.vscode/tasks.json", &task_file())]);
    assert_eq!(refusal_or_what_is_left(&repository, "main"), Ok(0));
}

#[test]
fn malware_on_another_branch_where_you_also_had_your_own_text_stops_the_run() {
    let repository = Repository::new("amend-own-file-varied-branch");
    repository.commit("start", &[(COPY, &task_file())]);
    repository.git(&["branch", "dev"]);
    repository.merge_with(&[(HARNESS, &task_file())]);
    repository.commit("nested", &[("app/.vscode/tasks.json", &task_file())]);
    repository.git(&["checkout", "-q", "dev"]);
    repository.commit("own", &[(HARNESS, "{}\n")]);
    repository.commit("on dev", &[(HARNESS, &task_file())]);
    repository.git(&["checkout", "-q", "main"]);
    let refused = refusal_or_what_is_left(&repository, "dev").unwrap_err();
    assert!(refused.contains("PayloadStillReachable") && refused.contains(&format!("{HARNESS} on dev")), "{refused}");
}

#[test]
fn your_own_version_a_merge_overwrote_comes_back() {
    let mine = "{\"version\":\"2.0.0\",\"tasks\":[{\"label\":\"build\",\"type\":\"shell\",\"command\":\"make\"}]}\n";
    let repository = Repository::new("amend-own-version-overwritten");
    repository.commit("start", &[(COPY, &task_file())]);
    repository.commit("mine", &[(HARNESS, mine)]);
    repository.merge_with(&[(HARNESS, &task_file())]);
    repository.commit("nested", &[("app/.vscode/tasks.json", &task_file())]);
    let ready = repository.rewritten();
    assert_eq!(repository.text_at("main", HARNESS), mine.trim_end());
    assert!(!paths_in(&repository, "main").contains("app/.vscode/tasks.json"));
    assert_eq!(named_as_left(&ready), [format!("{COPY} on main")]);
}

#[test]
fn a_copy_of_malware_older_than_a_short_history_goes_with_it() {
    let repository = Repository::new("amend-shallow-malware-first");
    repository.commit("start", &[("readme.md", "hello\n")]);
    repository.commit("harness", &[(HARNESS, &task_file())]);
    repository.commit("copy", &[(COPY, &task_file())]);
    repository.forget_history_before("HEAD~1");
    repository.rewritten();
    assert_eq!(repository.files_at("main"), named(&["readme.md"]));
}
