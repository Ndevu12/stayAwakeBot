//! `saw fix amend` on a merge that brought in files neither parent holds: what the rewritten merge records.
#![cfg(unix)]

#[path = "../../saw-git/tests/support/mod.rs"]
mod support;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use saw_act::amend::history::{CommittedFiles, Placing, VersionScan, VersionsScanned};
use saw_act::amend::rewrite::{Found, ReadyToDeliver, RewriteGithub, RewriteRun, Rewritten, rewrite_history};
use saw_act::fix::{EngineReads, FixEngine, FolderScan};
use saw_engine::policy::{Policy, PolicyRequest, Switches, resolve};
use saw_engine::scan::ScanSession;
use saw_git::pushed::Introduced;
use saw_model::fix_report::amend_outcome::AmendOutcome;
use saw_platform::deadline::Deadline;
use saw_platform::programs::auditors::AuditorPrograms;
use saw_platform::sandbox::Isolated;
use saw_utils::local_time::Now;

/// 2026-12-15T12:00:00Z.
const NOW: Now = Now { utc_microseconds: 1_797_336_000_000_000, local_offset_seconds: 0 };

/// Auditors none of which is installed.
struct NoneInstalled;

impl AuditorPrograms for NoneInstalled {
    fn installed(&self, _name: &str) -> bool {
        false
    }
    fn inside(&self, _name: &str, _folder: &Path) -> bool {
        false
    }
    fn printed(&self, _argv: &[String], _folder: &Path) -> Option<Vec<u8>> {
        None
    }
}

/// Stored versions read with the policy's payload matchers.
struct Versions<'a>(&'a ScanSession, &'a Policy);

impl VersionScan for Versions<'_> {
    fn scan(&self, repo: &Path, _display: &str, versions: &[Introduced]) -> VersionsScanned {
        let mut scanned = VersionsScanned::default();
        for batch in self.0.payload_versions(self.1, repo, versions) {
            let place = |at: usize| versions.iter().position(|given| given.path == batch.versions[at].path && given.oid == batch.versions[at].oid);
            scanned.findings.extend(batch.scan.findings.iter().map(|(finding, at)| (finding.clone(), at.and_then(place))));
            scanned.unread.extend(batch.scan.unread);
        }
        scanned
    }
}

impl CommittedFiles for Versions<'_> {
    fn scan_commit(&self, _repo: &Path, _commit: &str) -> Option<FolderScan> {
        None
    }
}

/// A repository in the sandbox, its files written and committed by the calls below.
struct Repository {
    isolated: Isolated,
    path: PathBuf,
}

impl Repository {
    fn new(label: &str) -> Repository {
        let isolated = Isolated::new(label).unwrap();
        let path = isolated.folder("repo").unwrap();
        let repository = Repository { isolated, path };
        repository.git(&["init", "-q", "-b", "main"]);
        for (key, value) in [("commit.gpgsign", "false"), ("user.name", "Ada"), ("user.email", "ada@example.test")] {
            repository.git(&["config", key, value]);
        }
        repository
    }

    fn git(&self, args: &[&str]) -> String {
        support::fixture_git(self.isolated.sandbox().env().os_variables(), &self.path, args, &[])
    }

    fn write(&self, files: &[(&str, &str)]) {
        for (path, text) in files {
            self.isolated.file(&format!("repo/{path}"), text.as_bytes()).unwrap();
        }
    }

    fn commit(&self, message: &str, files: &[(&str, &str)]) {
        self.write(files);
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", message]);
    }

    /// Merge a side branch, the merge recording `files` besides, and give the merge.
    fn merge_with(&self, files: &[(&str, &str)]) -> String {
        self.git(&["checkout", "-q", "-b", "side"]);
        self.commit("side", &[("side.txt", "side\n")]);
        self.git(&["checkout", "-q", "main"]);
        self.commit("main goes on", &[("main.txt", "main\n")]);
        self.git(&["merge", "-q", "--no-ff", "--no-commit", "side"]);
        self.commit("merge side", files);
        self.git(&["branch", "-q", "-D", "side"]);
        self.git(&["rev-parse", "HEAD"])
    }

    fn files_at(&self, commit: &str) -> BTreeSet<String> {
        self.git(&["ls-tree", "-r", "--name-only", commit]).lines().map(String::from).collect()
    }

    fn text_at(&self, commit: &str, path: &str) -> String {
        self.git(&["show", &format!("{commit}:{path}")])
    }

    /// Rewrite the history, which nothing refuses.
    fn rewritten(&self) -> Box<ReadyToDeliver> {
        self.outcome().unwrap_or_else(|refusal| panic!("refused: {:?}", refusal.reasons))
    }

    /// Rewrite the history as `saw fix amend` does before it delivers, with nobody to ask.
    fn outcome(&self) -> Result<Box<ReadyToDeliver>, AmendOutcome> {
        let config = self.isolated.file("saw.yml", b"{}\n").unwrap();
        let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: self.isolated.root(), acts_on: "the folder", switches: Switches::default() };
        let policy = resolve(&request).policy.unwrap();
        let session = ScanSession::open(self.isolated.sandbox().env().clone(), &policy, NOW, Deadline::none(), Arc::new(NoneInstalled)).unwrap();
        let engine = FixEngine::open(&session, &policy).unwrap();
        let run = session.local_run(&policy, false);
        let scan = EngineReads { run: &run }.folder(&self.path, "repo");
        let signatures: Vec<_> = policy.signatures().every_signature().into_iter().cloned().collect();
        let placing = Placing { signatures: &signatures, gitignore_markers: &engine.markers, judge: &engine.judge };
        let versions = Versions(&session, &policy);
        let github = RewriteGithub { signing_keys: &Vec::new, account: &|| None, remote_head: &|_| Some(None) };
        let rewrite = RewriteRun {
            git: session.git(),
            scratch: session.scratch(),
            repo: &self.path,
            display: "repo",
            slug: "your-org/your-repo",
            token: Some("fake-token-for-tests"),
            environment: self.isolated.sandbox().env(),
            placing: &placing,
            versions: &versions,
            committed: &versions,
            github: &github,
            operator_context: None,
            keep_operator_changes: true,
        };
        match rewrite_history(&rewrite, &scan, None, &mut Found::default()) {
            Rewritten::Ready(ready) => Ok(ready),
            Rewritten::Refused(refusal) => Err(refusal),
        }
    }
}

/// A task that runs a payload's font on opening the folder.
fn task_file() -> String {
    let run = ["node ./public/fonts/fa-solid-", "400.woff2"].concat();
    ["{\"version\": \"2.0.0\", \"tasks\": [{\"label\": \"eslint-check\", \"type\": \"shell\", \"command\": \"", &run, "\", \"runOptions\": {\"runOn\": \"folder", "Open\"}}]}\n"].concat()
}

/// The settings line that lets tasks run on opening the folder.
fn autorun_line() -> String {
    ["  \"task.allow", "AutomaticTasks\": \"on\",\n"].concat()
}

/// Settings with `lines` among others that run nothing.
fn settings_file(lines: &str) -> String {
    format!("{{\n  \"editor.tabSize\": 2,\n{lines}  \"files.eol\": \"\\n\"\n}}\n")
}

const SETTINGS: &str = ".vscode/settings.json";
const LAUNCH: (&str, &str) = (".vscode/launch.json", "{\"version\": \"0.2.0\", \"configurations\": []}\n");

fn named(paths: &[&str]) -> BTreeSet<String> {
    paths.iter().map(|path| path.to_string()).collect()
}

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
    let refusal = format!("{:?}", repository.outcome().err().unwrap().reasons);
    assert!(refusal.contains(MOVED), "{refusal}");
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
