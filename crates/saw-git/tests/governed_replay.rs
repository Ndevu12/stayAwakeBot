//! Tests for replaying an operator's command in a copy saw owns and reading what it changed.

use std::fs;
use std::path::{Path, PathBuf};

use saw_git::governed::reproduce::{SPARSE, reproduce};
use saw_git::governed::{ReplayedCommand, locate, replay};
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

mod support;

struct Places {
    isolated: Isolated,
    git: Git,
}

impl Places {
    fn new(name: &str) -> Places {
        let isolated = Isolated::new(name).unwrap();
        let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
        let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
        Places { isolated, git }
    }

    fn git_in(&self, folder: &Path, args: &[&str]) -> String {
        support::fixture_git(&self.git.inherited, folder, args, &[])
    }

    /// Make a repository with `a.txt` on `main` and a `topic` branch that changes it and adds `b.txt`.
    fn repository(&self) -> PathBuf {
        let repo = self.isolated.folder("repo").unwrap();
        self.git_in(&repo, &["init", "-q", "-b", "main"]);
        fs::write(repo.join("a.txt"), "one\n").unwrap();
        self.git_in(&repo, &["add", "a.txt"]);
        self.git_in(&repo, &["commit", "-q", "-m", "first"]);
        self.git_in(&repo, &["checkout", "-q", "-b", "topic"]);
        fs::write(repo.join("a.txt"), "two\n").unwrap();
        fs::write(repo.join("b.txt"), "new\n").unwrap();
        self.git_in(&repo, &["add", "a.txt", "b.txt"]);
        self.git_in(&repo, &["commit", "-q", "-m", "second"]);
        self.git_in(&repo, &["checkout", "-q", "main"]);
        repo
    }
}

fn command(sub: &str, rest: &[&str]) -> ReplayedCommand {
    ReplayedCommand { sub: sub.into(), rest: rest.iter().map(|word| word.to_string()).collect(), ..ReplayedCommand::default() }
}

#[test]
fn a_replayed_merge_names_each_file_it_writes_and_moves_the_branch_in_the_copy_only() {
    let places = Places::new("governed-merge");
    let repo = places.repository();
    let topic = places.git_in(&repo, &["rev-parse", "topic"]);
    let merging = command("merge", &["--ff-only", "topic"]);
    let location = locate(&places.git, &repo, &merging).unwrap();
    assert!(location.writable && location.prefix.as_os_str().is_empty());
    let into = places.isolated.folder("holding").unwrap();
    let holding = reproduce(&places.git, &location, &into, &merging, true).unwrap();
    let result = replay(&places.git, &holding, &merging, &[]).unwrap();
    assert!(result.finished, "{}", result.said);
    let written: Vec<(String, String)> = result.files.iter().map(|file| (String::from_utf8_lossy(&file.path).into_owned(), file.mode.clone())).collect();
    assert_eq!(written, vec![("a.txt".to_string(), "100644".to_string()), ("b.txt".to_string(), "100644".to_string())]);
    assert_eq!(result.files_after, places.git_in(&repo, &["rev-parse", "topic^{tree}"]));
    assert_eq!(result.refs.iter().map(|change| (change.name.as_slice(), change.new.as_str())).collect::<Vec<_>>(), vec![(b"refs/heads/main".as_slice(), topic.as_str())]);
    assert_eq!(fs::read_to_string(repo.join("a.txt")).unwrap(), "one\n");
    assert_eq!(places.git_in(&repo, &["rev-parse", "main"]), holding.base);
}

#[test]
fn uncommitted_work_reaches_the_copy_and_a_checkout_it_blocks_fails_there() {
    let places = Places::new("governed-checkout");
    let repo = places.repository();
    fs::write(repo.join("a.txt"), "mine\n").unwrap();
    let checking_out = command("checkout", &["topic"]);
    let location = locate(&places.git, &repo, &checking_out).unwrap();
    let into = places.isolated.folder("holding").unwrap();
    let holding = reproduce(&places.git, &location, &into, &checking_out, true).unwrap();
    assert_eq!(fs::read_to_string(holding.work.join("a.txt")).unwrap(), "mine\n");
    let result = replay(&places.git, &holding, &checking_out, &[]).unwrap();
    assert!(!result.finished && result.unchanged(), "{}", result.said);
    assert_eq!(result.exit_code, Some(1));
}

#[test]
fn the_copy_runs_no_hooks_keeps_names_as_written_and_carries_the_remote() {
    let places = Places::new("governed-settings");
    let repo = places.repository();
    places.git_in(&repo, &["remote", "add", "origin", "https://example.invalid/your-org/your-repo.git"]);
    places.git_in(&repo, &["config", "core.hooksPath", "/elsewhere/hooks"]);
    let location = locate(&places.git, &repo, &command("checkout", &["topic"])).unwrap();
    let into = places.isolated.folder("holding").unwrap();
    let holding = reproduce(&places.git, &location, &into, &command("checkout", &["topic"]), true).unwrap();
    let read = |key: &str| places.git_in(&holding.bare, &["config", "--file", "config", "--get", key]);
    assert_eq!(read("core.hooksPath"), into.join("no-hooks").to_string_lossy());
    assert_eq!(read("core.precomposeUnicode"), "false");
    assert_eq!(read("remote.origin.url"), "https://example.invalid/your-org/your-repo.git");
}

#[test]
fn a_folder_that_checks_out_part_of_its_files_is_refused() {
    let places = Places::new("governed-sparse");
    let repo = places.repository();
    places.git_in(&repo, &["config", "core.sparseCheckout", "true"]);
    let location = locate(&places.git, &repo, &command("checkout", &["topic"])).unwrap();
    let into = places.isolated.folder("holding").unwrap();
    let refused = reproduce(&places.git, &location, &into, &command("checkout", &["topic"]), true).unwrap_err();
    assert_eq!(refused, SPARSE);
}

#[test]
fn a_command_run_below_the_top_copies_the_whole_index_and_checks_out_there() {
    let places = Places::new("governed-prefix");
    let repo = places.repository();
    let below = places.isolated.folder("repo/deeper").unwrap();
    let checking_out = command("checkout", &["topic"]);
    let location = locate(&places.git, &below, &checking_out).unwrap();
    assert_eq!(location.prefix, std::path::Path::new("deeper/"));
    let into = places.isolated.folder("holding").unwrap();
    let holding = reproduce(&places.git, &location, &into, &checking_out, true).unwrap();
    assert!(holding.work.join("deeper").is_dir());
    let listed: Vec<String> = holding.index.keys().map(|path| String::from_utf8_lossy(path).into_owned()).collect();
    assert_eq!(listed, vec!["a.txt".to_string()], "the copy's index is the repository's, read from the top");
    let result = replay(&places.git, &holding, &checking_out, &[]).unwrap();
    assert!(result.finished, "{:?}", result.output);
    assert_eq!(result.refs.len(), 0);
    assert_eq!(result.head, "ref: refs/heads/topic");
    assert_eq!(location.work_tree.as_deref(), Some(repo.as_path()).map(|top| top.canonicalize().unwrap()).as_deref());
}

#[test]
fn a_fetch_with_no_remote_is_read_as_not_finished() {
    let places = Places::new("governed-fetch");
    let repo = places.repository();
    let fetching = command("fetch", &[]);
    let location = locate(&places.git, &repo, &fetching).unwrap();
    let into = places.isolated.folder("holding").unwrap();
    let holding = reproduce(&places.git, &location, &into, &fetching, false).unwrap();
    let result = replay(&places.git, &holding, &fetching, &[]).unwrap();
    assert!(!result.finished && result.unchanged());
    assert_eq!(result.output.1, "the repository has no remote to fetch from");
}
