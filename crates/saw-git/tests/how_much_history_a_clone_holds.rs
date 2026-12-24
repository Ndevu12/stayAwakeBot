//! Tests how far HEAD moved after a clone, and whether a clone holds its whole history.

use std::path::{Path, PathBuf};

use saw_git::repository_queries::{RepositoryQueries, is_fresh_from_a_clone, is_shallow};
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

mod support;

struct Origin {
    isolated: Isolated,
    git: Git,
    path: PathBuf,
}

impl Origin {
    fn new(name: &str) -> Origin {
        let isolated = Isolated::new(name).unwrap();
        let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
        let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
        let origin = Origin { path: isolated.folder("origin").unwrap(), isolated, git };
        origin.git_in(&origin.path, &["init", "-q", "-b", "main"]);
        for message in ["first", "second"] {
            origin.git_in(&origin.path, &["commit", "-q", "--allow-empty", "-m", message]);
        }
        origin
    }

    fn git_in(&self, folder: &Path, args: &[&str]) -> String {
        support::fixture_git(&self.git.inherited, folder, args, &[])
    }

    fn cloned(&self, name: &str, options: &[&str]) -> PathBuf {
        let clone = self.isolated.folder("clones").unwrap().join(name);
        let address = format!("file://{}{}", if cfg!(windows) { "/" } else { "" }, self.path.to_string_lossy().replace('\\', "/"));
        self.git_in(&self.path, &[&["clone", "-q"], options, &[&address, &clone.to_string_lossy()]].concat());
        clone
    }

    fn is_fresh(&self, repository: &Path) -> bool {
        is_fresh_from_a_clone(&RepositoryQueries::new(&self.git, None, repository))
    }

    fn is_shallow(&self, repository: &Path) -> bool {
        is_shallow(&RepositoryQueries::new(&self.git, None, repository))
    }
}

#[test]
fn a_clone_is_fresh_until_head_moves_a_second_time() {
    let origin = Origin::new("fresh-clone");
    for (name, options) in [("whole", &[][..]), ("no-files", &["--no-checkout"][..])] {
        let clone = origin.cloned(name, options);
        assert!(origin.is_fresh(&clone), "{name}");
        origin.git_in(&clone, &["checkout", "-q", "-b", "one"]);
        assert!(origin.is_fresh(&clone), "{name}, one move");
        origin.git_in(&clone, &["checkout", "-q", "-b", "two"]);
        assert!(!origin.is_fresh(&clone), "{name}, two moves");
        std::fs::remove_dir_all(clone.join(".git/logs")).unwrap();
        assert!(origin.is_fresh(&clone), "{name}, with no record of its moves");
    }
    assert!(!origin.is_fresh(&origin.path), "made here, not cloned");
}

#[test]
fn a_shallow_clone_holds_part_of_its_history_until_it_is_deepened() {
    let origin = Origin::new("shallow-clone");
    let clone = origin.cloned("shallow", &["--depth", "1"]);
    assert!(origin.is_shallow(&clone));
    origin.git_in(&clone, &["fetch", "-q", "--unshallow"]);
    assert!(!origin.is_shallow(&clone) && !origin.is_shallow(&origin.path));
    assert!(origin.is_shallow(&origin.isolated.folder("no-repository").unwrap()), "git could not say");
}
