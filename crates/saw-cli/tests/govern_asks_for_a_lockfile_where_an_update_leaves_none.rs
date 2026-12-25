//! Tests that a governed update is told to commit a lockfile where the folder holds none once it is in.

#![cfg(unix)]

mod support;

use std::fs;
use std::path::PathBuf;

use saw_platform::sandbox::Isolated;
use serde_json::Value;

use support::advisory_shelf::advisory_database;
use support::payload_repository::{commit_the_payload, git, ran, repository, saw};
use support::real_git;

const RANGE: &str = r#"{"dependencies": {"left-pad": "^1.3.0"}}"#;
const RANGE_DESCRIBED: &str = r#"{"description": "new", "dependencies": {"left-pad": "^1.3.0"}}"#;
const ONE_MORE: &str = r#"{"dependencies": {"left-pad": "^1.3.0", "right-pad": "^1.0.0"}}"#;
const LOCK: &str = r#"{"lockfileVersion": 3, "packages": {"node_modules/left-pad": {"version": "1.3.0"}}}"#;
const LOCK_OF_KNOWN_BAD: &str = r#"{"lockfileVersion": 3, "packages": {"node_modules/known-bad": {"version": "1.0.0"}}}"#;
const NOTE: &str = "package.json does not give the exact version of every npm dependency. Commit a lockfile so saw can audit them.";

/// A repository with an advisory database, on the branch `main`.
struct Project {
    sandbox: Isolated,
    folder: PathBuf,
}

/// What the check of an update answers: its verdict, its findings and its notes on lockfiles.
struct Checked {
    verdict: String,
    findings: usize,
    notes: Vec<String>,
}

impl Project {
    /// Make a repository whose first commit holds these files.
    fn holding(name: &str, files: &[(&str, &str)]) -> Project {
        let sandbox = Isolated::new(name).unwrap();
        let folder = repository(&sandbox);
        advisory_database(&sandbox);
        let project = Project { sandbox, folder };
        project.git(&["config", "user.name", "t"]);
        project.git(&["config", "user.email", "t@t"]);
        project.commit(files, &[]);
        project
    }

    fn git(&self, args: &[&str]) {
        git(&self.sandbox, &self.folder, args);
    }

    /// Commit these files written and these removed.
    fn commit(&self, written: &[(&str, &str)], removed: &[&str]) {
        for (path, text) in written {
            let path = self.folder.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        removed.iter().for_each(|path| fs::remove_file(self.folder.join(path)).unwrap());
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "--allow-empty", "-m", "a change"]);
    }

    /// Commit on a new branch `update` and go back to `main`.
    fn update(&self, written: &[(&str, &str)], removed: &[&str]) {
        self.git(&["checkout", "-q", "-b", "update"]);
        self.commit(written, removed);
        self.git(&["checkout", "-q", "main"]);
    }

    /// Check a git command as `saw govern prepare` does.
    fn check(&self, command: &[&str]) -> Checked {
        let holding = self.folder.with_file_name("holding");
        let asked = ["govern", "prepare", "--json", "--repo", self.folder.to_str().unwrap(), "--into", holding.to_str().unwrap(), "--tool", "git", "--"];
        let done = saw(&self.sandbox, &self.folder, &[&asked, command].concat(), None);
        let answer: Value = serde_json::from_slice(&done.stdout).unwrap_or_else(|_| panic!("{}", done.said()));
        let result = &answer["scan"]["results"][0];
        let notes = result["notes"].as_array().unwrap_or_else(|| panic!("{answer}"));
        Checked {
            verdict: result["verdict"].as_str().unwrap().to_string(),
            findings: result["findings"].as_array().unwrap().len(),
            notes: notes.iter().map(|note| note.as_str().unwrap().to_string()).filter(|note| note.contains("lockfile")).collect(),
        }
    }

    /// Give the notes on a clean merge of the branch `update`.
    fn notes_on_the_update(&self) -> Vec<String> {
        let checked = self.check(&["merge", "update"]);
        assert_eq!((checked.verdict.as_str(), checked.findings), ("clean", 0));
        checked.notes
    }
}

/// Give the notes on an update of a repository that holds these files.
fn notes_on(name: &str, held: &[(&str, &str)], written: &[(&str, &str)], removed: &[&str]) -> Vec<String> {
    let project = Project::holding(name, held);
    project.update(written, removed);
    project.notes_on_the_update()
}

#[test]
fn an_update_of_a_manifest_whose_lockfile_stays_has_no_note() {
    let held = [("package.json", RANGE), ("package-lock.json", LOCK), ("packages/a/package.json", RANGE)];
    assert!(notes_on("govern-lock-words", &held, &[("package.json", RANGE_DESCRIBED)], &[]).is_empty());
    assert!(notes_on("govern-lock-dependency", &held, &[("package.json", ONE_MORE)], &[]).is_empty());
    assert!(notes_on("govern-lock-below", &held, &[("packages/a/package.json", RANGE_DESCRIBED)], &[]).is_empty());
}

#[test]
fn an_update_that_adds_a_manifest_where_no_lockfile_is_has_the_note() {
    assert_eq!(notes_on("govern-lock-none", &[], &[("package.json", RANGE)], &[]), [NOTE]);
    let beside = notes_on("govern-lock-elsewhere", &[("web/package.json", RANGE), ("web/package-lock.json", LOCK)], &[("app/package.json", RANGE)], &[]);
    assert_eq!(beside, [format!("app/{NOTE}")]);
}

#[test]
fn an_update_that_removes_the_lockfile_has_the_note() {
    let held = [("package.json", RANGE), ("package-lock.json", LOCK)];
    assert_eq!(notes_on("govern-lock-removed", &held, &[], &["package-lock.json"]), [NOTE]);
    assert_eq!(notes_on("govern-lock-removed-too", &held, &[("package.json", RANGE_DESCRIBED)], &["package-lock.json"]), [NOTE]);
    let another = [("yarn.lock", "left-pad@^1.3.0:\n  version \"1.3.0\"\n")];
    assert!(notes_on("govern-lock-replaced", &held, &another, &["package-lock.json"]).is_empty());
}

#[test]
fn every_kind_of_project_is_told_by_its_own_lockfile() {
    let kinds = [
        ("js/package.json", RANGE, "js/pnpm-lock.yaml"),
        ("python/pyproject.toml", "[project]\nname = 'x'\ndependencies = ['django>=2.0']\n", "python/uv.lock"),
        ("rust/Cargo.toml", "[package]\n", "rust/Cargo.lock"),
        ("ruby/Gemfile", "source 'x'\n", "ruby/Gemfile.lock"),
        ("php/composer.json", "{}", "php/composer.lock"),
        ("net/App.csproj", "<Project/>\n", "net/packages.lock.json"),
        ("java/build.gradle", "plugins {}\n", "java/gradle.lockfile"),
        ("dart/pubspec.yaml", "name: x\n", "dart/pubspec.lock"),
    ];
    let held: Vec<(&str, &str)> = kinds.iter().flat_map(|(manifest, text, lockfile)| [(*manifest, *text), (*lockfile, "")]).collect();
    let changed: Vec<(String, String)> = kinds.iter().map(|(manifest, text, _)| (manifest.to_string(), format!("{text}\n"))).collect();
    let changed: Vec<(&str, &str)> = changed.iter().map(|(manifest, text)| (manifest.as_str(), text.as_str())).collect();
    assert!(notes_on("govern-lock-kinds", &held, &changed, &[]).is_empty());
    let lockfiles = kinds.map(|(_, _, lockfile)| lockfile);
    let told = notes_on("govern-lock-kinds-removed", &held, &[], &lockfiles);
    let mut manifests = kinds.map(|(manifest, ..)| manifest);
    manifests.sort_unstable();
    assert_eq!(told.iter().map(|note| note.split(' ').next().unwrap()).collect::<Vec<_>>(), manifests);
}

#[test]
fn a_merge_that_stops_for_a_conflict_is_told_by_what_it_leaves() {
    let held = [("package.json", RANGE), ("package-lock.json", LOCK), ("words.txt", "one\n")];
    let kept = Project::holding("govern-lock-conflict", &held);
    kept.update(&[("package.json", RANGE_DESCRIBED)], &[]);
    kept.commit(&[("package.json", ONE_MORE)], &[]);
    assert!(kept.check(&["merge", "update"]).notes.is_empty());
    let removed = Project::holding("govern-lock-conflict-removed", &held);
    removed.update(&[("words.txt", "two\n")], &["package-lock.json"]);
    removed.commit(&[("words.txt", "three\n")], &[]);
    assert_eq!(removed.check(&["merge", "update"]).notes, [NOTE]);
}

/// Give the notes on continuing a rebase whose last commit brings the payload with these changes.
fn notes_on_the_rest_of_a_rebase(name: &str, written: &[(&str, &str)], removed: &[&str]) -> Vec<String> {
    let project = Project::holding(name, &[("package.json", RANGE), ("package-lock.json", LOCK), ("words.txt", "one\n")]);
    project.git(&["checkout", "-q", "-b", "update"]);
    project.commit(&[("words.txt", "two\n")], &[]);
    project.commit(written, removed);
    commit_the_payload(&project.sandbox, &project.folder);
    project.git(&["checkout", "-q", "main"]);
    project.commit(&[("words.txt", "three\n")], &[]);
    let stopped = ran(&project.sandbox, &real_git(&project.sandbox), &["rebase", "main", "update"], &project.folder, None);
    assert!(!stopped.success(), "{}", stopped.said());
    project.git(&["add", "words.txt"]);
    let checked = project.check(&["rebase", "--continue"]);
    assert_eq!(checked.verdict, "infected");
    checked.notes
}

#[test]
fn the_rest_of_a_rebase_is_told_by_what_it_leaves() {
    assert!(notes_on_the_rest_of_a_rebase("govern-lock-rebase", &[("package.json", RANGE_DESCRIBED)], &[]).is_empty());
    assert_eq!(notes_on_the_rest_of_a_rebase("govern-lock-rebase-removed", &[], &["package-lock.json"]), [NOTE]);
}

#[test]
fn what_the_folder_already_names_stays_out_of_the_verdict_on_an_update() {
    let held = [("package.json", RANGE), ("package-lock.json", LOCK_OF_KNOWN_BAD)];
    assert!(notes_on("govern-lock-known-bad", &held, &[("package.json", RANGE_DESCRIBED)], &[]).is_empty());
    let pinned = [("package.json", r#"{"dependencies": {"known-bad": "1.0.0", "left-pad": "^1.3.0"}}"#), ("package-lock.json", LOCK)];
    assert_eq!(notes_on("govern-lock-known-bad-pinned", &pinned, &[], &["package-lock.json"]), [NOTE]);
    let brings = Project::holding("govern-lock-known-bad-brought", &[("package.json", RANGE), ("package-lock.json", LOCK)]);
    brings.update(&[("package-lock.json", LOCK_OF_KNOWN_BAD)], &[]);
    assert_eq!(brings.check(&["merge", "update"]).verdict, "infected");
}
