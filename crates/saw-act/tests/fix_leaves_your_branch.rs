//! A fix never takes over a branch the operator has checked out, and never drops a commit made on its
//! branch while it was working.

#[path = "../../saw-git/tests/support/mod.rs"]
mod support;

use std::path::{Path, PathBuf};

use saw_act::fix::FixCheckout;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::scratch::Scratch;

const BRANCH: &str = "security/auto-clean-main";

struct Place {
    isolated: Isolated,
    git: Git,
    repo: PathBuf,
}

impl Place {
    fn new(name: &str) -> Place {
        let isolated = Isolated::new(name).unwrap();
        let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
        let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
        let repo = isolated.folder("repo").unwrap();
        let place = Place { isolated, git, repo };
        place.run(&["init", "-q", "-b", "main"]);
        for (key, value) in [("user.name", "T"), ("user.email", "t@t.test"), ("commit.gpgsign", "false")] {
            place.run(&["config", key, value]);
        }
        std::fs::write(place.repo.join("README.md"), "hello\n").unwrap();
        place.run(&["add", "-A"]);
        place.run(&["commit", "-q", "-m", "first"]);
        place
    }

    fn run(&self, args: &[&str]) -> String {
        support::fixture_git(&self.git.inherited, &self.repo, args, &[]).trim().to_string()
    }

    fn scratch(&self) -> Scratch {
        Scratch::new(self.isolated.folder("scratch").unwrap(), self.isolated.folder("scratch/kept").unwrap())
    }

    fn open<'a>(&'a self, scratch: &Scratch) -> Option<FixCheckout<'a>> {
        FixCheckout::open(&self.git, scratch, &self.repo, BRANCH, "main")
    }
}

fn change(folder: &Path) {
    std::fs::write(folder.join("README.md"), "cleaned\n").unwrap();
}

#[test]
fn a_fix_lands_on_its_branch_when_nobody_else_uses_it() {
    let place = Place::new("fix-branch-free");
    let scratch = place.scratch();
    let mut fix = place.open(&scratch).unwrap();
    change(&fix.dir);
    assert!(fix.commit("clean"));
    assert_eq!(place.run(&["rev-parse", BRANCH]), fix.tip());
}

#[test]
fn a_commit_made_on_the_branch_meanwhile_is_kept() {
    let place = Place::new("fix-branch-moved");
    let scratch = place.scratch();
    let mut fix = place.open(&scratch).unwrap();
    let yours = place.run(&["commit-tree", "-p", BRANCH, "-m", "yours", &format!("{BRANCH}^{{tree}}")]);
    place.run(&["update-ref", &format!("refs/heads/{BRANCH}"), &yours]);
    change(&fix.dir);
    assert!(!fix.commit("clean"));
    assert_eq!(place.run(&["rev-parse", BRANCH]), yours);
}

#[test]
fn a_branch_checked_out_meanwhile_is_left_as_it_is() {
    let place = Place::new("fix-branch-taken");
    let scratch = place.scratch();
    let mut fix = place.open(&scratch).unwrap();
    place.run(&["checkout", "-q", BRANCH]);
    let before = place.run(&["rev-parse", BRANCH]);
    change(&fix.dir);
    assert!(!fix.commit("clean"));
    assert_eq!(place.run(&["rev-parse", BRANCH]), before);
    assert_eq!(place.run(&["status", "--porcelain"]), "");
}

#[test]
fn a_branch_a_linked_checkout_holds_is_not_opened() {
    let place = Place::new("fix-branch-linked");
    let linked = place.isolated.folder("linked").unwrap();
    place.run(&["worktree", "add", "-q", "-b", BRANCH, &linked.display().to_string()]);
    let scratch = place.scratch();
    assert!(place.open(&scratch).is_none());
}
