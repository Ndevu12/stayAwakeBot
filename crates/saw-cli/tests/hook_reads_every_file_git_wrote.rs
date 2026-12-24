//! Tests which files git wrote as each hook event moved HEAD: every file a move brought, whichever
//! commits git names for it, and no answer where git names none.

use std::fs;
use std::path::PathBuf;

use saw_cli::commands::hook::arrival::{files_git_wrote, is_the_first_checkout, names_no_commit};
use saw_engine::ledger::hook_operations::names_git;
use saw_git::repository_queries::RepositoryQueries;
use saw_git::working_tree::written_since::files_written_since;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

mod support;

struct Repository {
    isolated: Isolated,
    git: Git,
    root: PathBuf,
}

impl Repository {
    fn new(name: &str) -> Repository {
        let isolated = Isolated::new(name).unwrap();
        let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
        let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
        let repository = Repository { root: isolated.folder("repo").unwrap(), isolated, git };
        repository.git(&["init", "-q", "-b", "main"]);
        repository
    }

    fn git(&self, args: &[&str]) -> String {
        support::payload_repository::git(&self.isolated, &self.root, args)
    }

    fn commit(&self, file: &str, text: &str) -> String {
        fs::write(self.root.join(file), text).unwrap();
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", text]);
        self.git(&["rev-parse", "HEAD"])
    }

    fn wrote(&self, event: &str, args: &[&str], given: &str, head: &str) -> Option<Vec<String>> {
        let args: Vec<String> = args.iter().map(|word| word.to_string()).collect();
        let written = files_git_wrote(&RepositoryQueries::new(&self.git, None, &self.root), event, &args, given, head)?;
        Some(written.into_iter().map(|name| String::from_utf8(name).unwrap()).collect())
    }
}

fn names(files: &[&str]) -> Option<Vec<String>> {
    Some(files.iter().map(|file| file.to_string()).collect())
}

#[test]
fn a_checkout_wrote_what_differs_from_the_commit_it_left() {
    let repository = Repository::new("wrote-checkout");
    let first = repository.commit("a.js", "one");
    let second = repository.commit("b.js", "two");
    assert_eq!(repository.wrote("post-checkout", &[&first, &second, "1"], "", &second), names(&["b.js"]));
    assert_eq!(repository.wrote("post-checkout", &[&second, &second, "1"], "", &second), names(&[]));
    repository.git(&["rm", "-q", "a.js"]);
    repository.git(&["commit", "-q", "-m", "removed"]);
    let third = repository.git(&["rev-parse", "HEAD"]);
    assert_eq!(repository.wrote("post-checkout", &[&second, &third, "1"], "", &third), names(&["a.js"]), "a removed path counts");
    for before in [&"0".repeat(40), &"0".repeat(64), "main", "--all", &"a".repeat(40)] {
        assert_eq!(repository.wrote("post-checkout", &[before, &second, "1"], "", &second), None, "{before}");
    }
}

#[test]
fn a_merge_wrote_what_differs_from_where_head_was() {
    let repository = Repository::new("wrote-merge");
    let first = repository.commit("a.js", "one");
    let second = repository.commit("b.js", "two");
    assert_eq!(repository.wrote("post-merge", &["0"], "", &second), None);
    repository.git(&["update-ref", "ORIG_HEAD", &first]);
    assert_eq!(repository.wrote("post-merge", &["0"], "", &second), names(&["b.js"]));
}

#[test]
fn a_rebase_wrote_what_each_commit_it_rewrote_brought() {
    let repository = Repository::new("wrote-rebase");
    let first = repository.commit("a.js", "one");
    let second = repository.commit("b.js", "two");
    let third = repository.commit("b.js", "three");
    let last = repository.commit("c.js", "four");
    let pairs = format!("{first} {second}\nnot a pair\n{second} {third} more\n");
    assert_eq!(repository.wrote("post-rewrite", &["rebase"], "", &last), None);
    assert_eq!(repository.wrote("post-rewrite", &["amend"], &pairs, &last), names(&["b.js"]));
    repository.git(&["update-ref", "ORIG_HEAD", &third]);
    assert_eq!(repository.wrote("post-rewrite", &["rebase"], &pairs, &last), names(&["b.js", "c.js"]));
    let unknown = format!("{} {last}\n", "a".repeat(40));
    assert_eq!(repository.wrote("post-rewrite", &["rebase"], &unknown, &last), None);
}

#[test]
fn a_file_checkout_wrote_the_tracked_files_no_older_than_its_command() {
    let repository = Repository::new("wrote-files");
    repository.commit("a.js", "one");
    repository.commit("gone.js", "two");
    fs::remove_file(repository.root.join("gone.js")).unwrap();
    fs::write(repository.root.join("untracked.js"), "three").unwrap();
    let queries = RepositoryQueries::new(&repository.git, None, &repository.root);
    let since = |moment: i128| files_written_since(&queries, &repository.root, moment).unwrap();
    assert_eq!(since(0), [b"a.js".to_vec()].into());
    let an_hour_from_now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as i128 + 3_600_000_000_000;
    assert!(since(an_hour_from_now).is_empty());
}

#[test]
fn only_the_first_checkout_after_a_clone_counts_as_one() {
    let source = Repository::new("wrote-first");
    source.commit("a.js", "one");
    let root = source.isolated.root().join("clone");
    source.git(&["clone", "-q", ".", root.to_str().unwrap()]);
    let clone = Repository { root, ..source };
    let queries = RepositoryQueries::new(&clone.git, None, &clone.root);
    clone.git(&["checkout", "-q", "-b", "one"]);
    assert!(is_the_first_checkout(&queries, "post-checkout"));
    assert!(!is_the_first_checkout(&queries, "post-merge"));
    clone.git(&["checkout", "-q", "-b", "two"]);
    assert!(!is_the_first_checkout(&queries, "post-checkout"));
}

#[test]
fn the_zeros_git_writes_for_a_clone_name_no_commit_at_either_id_length() {
    assert!(names_no_commit(&"0".repeat(40)) && names_no_commit(&"0".repeat(64)));
    assert!(!names_no_commit("") && !names_no_commit(&format!("{}1", "0".repeat(39))));
}

#[test]
fn a_program_git_keeps_under_its_own_name_counts_as_git() {
    for name in ["git", "git.exe", "git-checkout", "git-restore"] {
        assert!(names_git(name), "{name}");
    }
    for name in ["sh", "gitk", "legit", ""] {
        assert!(!names_git(name), "{name}");
    }
}
