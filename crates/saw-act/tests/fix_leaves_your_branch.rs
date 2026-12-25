//! A fix never takes over a branch the operator has checked out, never drops a commit made on its
//! branch while it was working, writes nowhere but its own folder, and commits only what it changed.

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
        Place::storing(name, "sha1")
    }

    /// Make a repository that names its objects with this hash.
    fn storing(name: &str, hash: &str) -> Place {
        let isolated = Isolated::new(name).unwrap();
        let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
        let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
        let repo = isolated.folder("repo").unwrap();
        let place = Place { isolated, git, repo };
        place.run(&["init", "-q", "-b", "main", "--object-format", hash]);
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
    change(&fix.folders().first().dir);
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
    change(&fix.folders().first().dir);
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
    change(&fix.folders().first().dir);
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

/// Point main at a commit whose tree holds these entries, however git would refuse to stage them.
fn commit_entries(place: &Place, entries: &[(&str, &str)]) {
    let mut tree = Vec::new();
    for (entry, id) in entries {
        tree.extend(entry.as_bytes());
        tree.push(0);
        tree.extend((0..id.len()).step_by(2).map(|at| u8::from_str_radix(&id[at..at + 2], 16).unwrap()));
    }
    std::fs::write(place.repo.join("tree"), tree).unwrap();
    let tree = place.run(&["hash-object", "-w", "-t", "tree", "--literally", "tree"]);
    let commit = place.run(&["commit-tree", &tree, "-m", "crafted"]);
    place.run(&["update-ref", "refs/heads/main", &commit]);
}

#[test]
fn a_base_that_reaches_outside_the_fixs_folder_is_refused_with_nothing_written() {
    let place = Place::new("fix-stays-in-its-folder");
    let scratch = place.scratch();
    let outside = place.isolated.folder("outside").unwrap();
    std::fs::write(place.repo.join("target"), outside.display().to_string()).unwrap();
    let link = place.run(&["hash-object", "-w", "target"]);
    let folder = place.run(&["rev-parse", "main^{tree}"]);
    let through_a_link = [("120000 docs", link.as_str()), ("40000 docs", folder.as_str())];
    for entries in [&through_a_link[..], &[("40000 ..", folder.as_str())], &[("40000 .git", folder.as_str())], &[("40000 .GIT", folder.as_str())]] {
        commit_entries(&place, entries);
        assert!(place.open(&scratch).is_none(), "{entries:?}");
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0, "{entries:?}");
        assert!(!place.isolated.folder("scratch").unwrap().join("README.md").exists(), "{entries:?}");
        assert!(place.run(&["branch", "--list", BRANCH]).is_empty(), "{entries:?}");
    }
}

/// List what the fix branch changes on main: each entry's status letter and name.
fn changes(place: &Place) -> Vec<String> {
    let listed = place.run(&["diff-tree", "-r", "--no-renames", "--name-status", "main", BRANCH]);
    listed.lines().map(|line| line.replace('\t', " ")).collect()
}

#[test]
fn a_fix_removes_a_file_whatever_hash_names_the_objects() {
    for hash in ["sha1", "sha256"] {
        let place = Place::storing(&format!("fix-objects-{hash}"), hash);
        let scratch = place.scratch();
        let mut fix = place.open(&scratch).unwrap();
        std::fs::remove_file(fix.folders().first().dir.join("README.md")).unwrap();
        assert!(fix.commit("clean"), "{hash}");
        assert_eq!(changes(&place), ["D README.md"], "{hash}");
    }
}

#[test]
fn a_fix_commits_only_the_files_it_changed() {
    let place = Place::new("fix-commits-its-changes");
    std::fs::write(place.repo.join("target"), "README.md").unwrap();
    let object = place.run(&["hash-object", "-w", "target"]);
    std::fs::remove_file(place.repo.join("target")).unwrap();
    for (mode, name) in [("100755", "run.sh"), ("120000", "link")] {
        place.run(&["update-index", "--add", "--cacheinfo", &format!("{mode},{object},{name}")]);
    }
    place.run(&["commit", "-q", "-m", "a program and a link"]);
    let scratch = place.scratch();
    let mut checkout = place.open(&scratch).unwrap();
    assert!(!checkout.commit("nothing changed"));
    change(&checkout.folders().first().dir);
    assert!(checkout.commit("fix"));
    assert_eq!(changes(&place), vec!["M README.md"]);
    std::fs::write(checkout.folders().first().dir.join("run.sh"), "cleaned\n").unwrap();
    std::fs::remove_file(checkout.folders().first().dir.join("link")).unwrap();
    std::fs::write(checkout.folders().first().dir.join("new.txt"), "new\n").unwrap();
    assert!(checkout.commit("fix again"));
    assert_eq!(changes(&place), vec!["M README.md", "D link", "A new.txt", "M run.sh"]);
    assert!(place.run(&["ls-tree", BRANCH, "run.sh"]).starts_with("100755 "));
}

#[test]
#[cfg(target_os = "linux")]
fn a_name_that_is_not_utf8_or_holds_a_backslash_is_committed_as_stored() {
    use std::os::unix::ffi::OsStrExt;
    let named = |name: &'static [u8]| Path::new(std::ffi::OsStr::from_bytes(name));
    let place = Place::new("fix-commits-odd-names");
    for name in [&b"caf\xe9.txt"[..], b"gone-\xe9.txt", b"unit\\x2d.service"] {
        std::fs::write(place.repo.join(named(name)), "plain\n").unwrap();
    }
    std::os::unix::fs::symlink(named(b"caf\xe9.txt"), place.repo.join("link")).unwrap();
    place.run(&["add", "-A"]);
    place.run(&["commit", "-q", "-m", "odd names"]);
    let scratch = place.scratch();
    let mut checkout = place.open(&scratch).unwrap();
    assert_eq!(std::fs::read_link(checkout.folders().first().dir.join("link")).unwrap(), named(b"caf\xe9.txt"));
    std::fs::remove_file(checkout.folders().first().dir.join(named(b"gone-\xe9.txt"))).unwrap();
    assert!(checkout.commit("fix"));
    assert_eq!(changes(&place), vec![r#"D "gone-\351.txt""#]);
}
