//! Tests which files git wrote as each hook event moved HEAD: every file a move brought, whichever
//! commits git names for it, and no answer where git names none.

use std::fs;
use std::path::PathBuf;

use saw_cli::commands::hook::arrival::{NO_COMMIT, files_git_wrote};
use saw_git::repository_queries::RepositoryQueries;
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
    for before in [NO_COMMIT, "main", "--all", &"a".repeat(40)] {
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
