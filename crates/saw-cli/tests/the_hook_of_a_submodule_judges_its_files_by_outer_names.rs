//! Tests that a file that arrives in a submodule is judged by the names links in the repositories around it give it.

#![cfg(unix)]

mod support;

use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::Output;
use support::hooked_repository::Hooked;
use support::linked_tool_folder::{CLEAN_TASKS, committed, linked, payload_tasks, written};
use support::payload_repository::{NO_COMMIT, git, saw};

const HELD_BY_THE_REPOSITORY: &str = "the config your hooks scan with is inside this repository or one it is a submodule of";

/// A repository whose hooks scan with a config, and one kept inside it.
struct Nested {
    outer: Hooked,
    inner: PathBuf,
}

impl Nested {
    /// Make a repository with files at a path inside another, which has one link.
    fn holding(sandbox: &str, at: &str, files: &[(&str, &str)], (link, target): (&str, &str)) -> Nested {
        let outer = Hooked::with_config(Isolated::new(sandbox).unwrap(), "allowlist: []\n");
        let inner = made_inside(&outer.sandbox, &outer.repo, at, files);
        linked(&outer.repo, target, link);
        committed(&outer.sandbox, &outer.repo);
        Nested { outer, inner }
    }

    /// Run the hook git runs in the inner repository once it is checked out for the first time.
    fn checked_out(&self) -> Output {
        hooked_in(&self.outer, &self.inner, &["post-checkout", NO_COMMIT, &git(&self.outer.sandbox, &self.inner, &["rev-parse", "HEAD"]), "1"])
    }

    /// Commit a file in the inner repository and run the hook git runs once a pull brought it.
    fn pulled(&self, name: &str, text: &str) -> Output {
        let before = git(&self.outer.sandbox, &self.inner, &["rev-parse", "HEAD"]);
        written(&self.inner, name, text);
        committed(&self.outer.sandbox, &self.inner);
        git(&self.outer.sandbox, &self.inner, &["update-ref", "ORIG_HEAD", &before]);
        hooked_in(&self.outer, &self.inner, &["post-merge", "0"])
    }
}

/// Make a repository with files inside another, tracked there like a submodule once the outer one commits.
fn made_inside(sandbox: &Isolated, outer: &Path, at: &str, files: &[(&str, &str)]) -> PathBuf {
    let inner = outer.join(at);
    written(&inner, "readme.md", "a library\n");
    git(sandbox, &inner, &["init", "-q", "-b", "main"]);
    files.iter().for_each(|(name, text)| written(&inner, name, text));
    committed(sandbox, &inner);
    inner
}

fn hooked_in(outer: &Hooked, folder: &Path, event: &[&str]) -> Output {
    let given = [&["hook", "run", "--config", outer.config.to_str().unwrap()], event].concat();
    saw(&outer.sandbox, folder, &given, None)
}

/// Give a config that allows each finding of a scan of the repository.
fn allowing_what_a_scan_finds(hooked: &Hooked) -> String {
    let said = saw(&hooked.sandbox, &hooked.repo, &["scan", "--json", "."], None);
    let report: serde_json::Value = serde_json::from_slice(&said.stdout).unwrap();
    let findings = report["results"][0]["findings"].as_array().unwrap();
    let rules: Vec<String> = findings.iter().map(|finding| format!("  - signature: {}\n    path_glob: '.vscode/**'\n", finding["signature_id"].as_str().unwrap())).collect();
    assert!(!rules.is_empty(), "{}", said.said());
    format!("allowlist:\n{}", rules.concat())
}

fn assert_warned_of(done: &Output, repository: &Path, name: &str) {
    let folder = repository.file_name().unwrap().to_str().unwrap();
    assert!(done.said().contains("WORM DETECTED") && done.said().contains(name) && done.said().contains(folder), "{name}: {}", done.said());
    assert_eq!(done.code, Some(1), "{name}: {}", done.said());
}

fn assert_silent(done: &Output) {
    assert_eq!((done.code, done.said().as_str()), (Some(0), ""));
}

#[test]
fn a_payload_an_outer_link_opens_is_reported_once_the_submodule_is_checked_out_or_pulled() {
    let payload = payload_tasks();
    for (at, (link, target)) in [(".vscode", "sub/kept"), ("app/.vscode", "../sub/kept"), (".vscode/tasks.json", "../sub/kept/tasks.json")].into_iter().enumerate() {
        let infected = Nested::holding(&format!("outer-link-first-{at}"), "sub", &[("kept/tasks.json", &payload)], (link, target));
        let name = if link.ends_with(".json") { link.to_string() } else { format!("{link}/tasks.json") };
        assert_warned_of(&infected.checked_out(), &infected.outer.repo, &name);
        let clean = Nested::holding(&format!("outer-link-later-{at}"), "sub", &[("kept/tasks.json", CLEAN_TASKS)], (link, target));
        assert_silent(&clean.checked_out());
        assert_warned_of(&clean.pulled("kept/tasks.json", &payload), &clean.outer.repo, &name);
    }
}

#[test]
fn a_payload_in_a_submodule_of_a_submodule_is_reported_by_the_outermost_link() {
    let nested = Nested::holding("outer-link-two-levels", "sub", &[("readme.txt", "x")], (".vscode", "sub/deep/kept"));
    let deep = made_inside(&nested.outer.sandbox, &nested.inner, "deep", &[("kept/tasks.json", &payload_tasks())]);
    committed(&nested.outer.sandbox, &nested.inner);
    committed(&nested.outer.sandbox, &nested.outer.repo);
    let head = git(&nested.outer.sandbox, &deep, &["rev-parse", "HEAD"]);
    assert_warned_of(&hooked_in(&nested.outer, &deep, &["post-checkout", NO_COMMIT, &head, "1"]), &nested.outer.repo, ".vscode/tasks.json");
}

#[test]
fn a_link_added_around_a_submodule_on_record_as_clean_is_reported_by_its_next_hook() {
    let nested = Nested::holding("outer-link-after-clean", "sub", &[("kept/tasks.json", &payload_tasks())], ("notes", "index.js"));
    assert_silent(&nested.checked_out());
    let head = git(&nested.outer.sandbox, &nested.inner, &["rev-parse", "HEAD"]);
    let nothing_new = || hooked_in(&nested.outer, &nested.inner, &["post-checkout", &head, &head, "1"]);
    assert_silent(&nothing_new());
    linked(&nested.outer.repo, "sub/kept", ".vscode");
    committed(&nested.outer.sandbox, &nested.outer.repo);
    assert_warned_of(&nothing_new(), &nested.outer.repo, ".vscode/tasks.json");
}

#[test]
fn a_payload_in_a_submodule_that_is_the_folder_of_a_tool_is_reported() {
    for (at, place) in [".vscode", "app/.vscode"].into_iter().enumerate() {
        let nested = Nested::holding(&format!("outer-tool-folder-{at}"), place, &[("tasks.json", &payload_tasks())], ("notes", "index.js"));
        assert_warned_of(&nested.checked_out(), &nested.outer.repo, &format!("{place}/tasks.json"));
    }
}

#[test]
fn a_link_in_a_folder_the_operator_leaves_out_is_not_reported() {
    let nested = Nested::holding("outer-link-left-out", "sub", &[("kept/tasks.json", &payload_tasks())], ("fixtures/.vscode", "../sub/kept"));
    assert_warned_of(&nested.checked_out(), &nested.outer.repo, "fixtures/.vscode/tasks.json");
    std::fs::write(&nested.outer.config, "settings:\n  exclude_dirs: [\"fixtures\", \".git\"]\n").unwrap();
    let done = nested.checked_out();
    assert!(!done.said().contains("WORM DETECTED"), "{}", done.said());
}

#[test]
fn the_outer_repository_is_reported_again_by_its_own_next_hook() {
    let nested = Nested::holding("outer-link-forgets-clean", "sub", &[("kept/tasks.json", CLEAN_TASKS)], (".vscode", "sub/kept"));
    assert_eq!(nested.outer.clone_hook().code, Some(0));
    let head = nested.outer.head();
    assert_silent(&nested.outer.hook("post-checkout", &[&head, &head, "1"], None));
    nested.pulled("kept/tasks.json", &payload_tasks());
    assert_warned_of(&nested.outer.hook("post-checkout", &[&head, &head, "1"], None), &nested.outer.repo, ".vscode/tasks.json");
}

#[test]
fn a_config_the_outer_repository_holds_allows_nothing_there() {
    let mut nested = Nested::holding("outer-link-config", "sub", &[("kept/tasks.json", &payload_tasks())], (".vscode", "sub/kept"));
    let allowing = allowing_what_a_scan_finds(&nested.outer);
    std::fs::write(&nested.outer.config, &allowing).unwrap();
    let by_the_operator = nested.checked_out();
    assert!(!by_the_operator.said().contains("WORM DETECTED"), "{}", by_the_operator.said());
    written(&nested.outer.repo, "saw.yml", &allowing);
    nested.outer.config = nested.outer.repo.join("saw.yml");
    let done = nested.checked_out();
    assert_warned_of(&done, &nested.outer.repo, ".vscode/tasks.json");
    assert_eq!(done.said().matches(HELD_BY_THE_REPOSITORY).count(), 1, "{}", done.said());
}

#[test]
fn a_repository_kept_in_the_folder_of_another_stays_apart_from_it() {
    let nested = Nested::holding("outer-link-no-submodule", "vendor/other", &[("kept/tasks.json", &payload_tasks())], ("app/readme", "index.js"));
    git(&nested.outer.sandbox, &nested.outer.repo, &["rm", "-q", "--cached", "vendor/other"]);
    linked(&nested.outer.repo, "vendor/other/kept", ".vscode");
    assert_silent(&nested.checked_out());
}
