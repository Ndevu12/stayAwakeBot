//! Tests that the uncommitted-change check reads a file converted by git's rules for its path, a
//! submodule off its commit, and untracked files through the operator's global ignore file.

use std::fs;
use std::path::{Path, PathBuf};

use saw_git::working_tree::uncommitted::uncommitted_paths;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

mod support;

struct Checkout {
    isolated: Isolated,
    git: Git,
    repo: PathBuf,
}

impl Checkout {
    fn new(name: &str, attributes: &str, settings: &[(&str, &str)]) -> Checkout {
        let isolated = Isolated::new(name).unwrap();
        let mut env = isolated.sandbox().env().os_variables().clone();
        env.insert("XDG_CONFIG_HOME".into(), isolated.folder("xdg").unwrap().into_os_string());
        let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
        let git = Git::new(folders, env);
        let repo = isolated.folder("repo").unwrap();
        let checkout = Checkout { isolated, git, repo };
        checkout.git_in(&checkout.repo, &["init", "-q", "-b", "main"]);
        for (key, value) in settings {
            checkout.git_in(&checkout.repo, &["config", key, value]);
        }
        if !attributes.is_empty() {
            fs::write(checkout.repo.join(".gitattributes"), attributes).unwrap();
        }
        fs::write(checkout.repo.join("a.txt"), "one\n$Id$\ntwo\n").unwrap();
        checkout.git_in(&checkout.repo, &["add", "-A"]);
        checkout.git_in(&checkout.repo, &["commit", "-q", "-m", "first"]);
        fs::remove_file(checkout.repo.join("a.txt")).unwrap();
        checkout.git_in(&checkout.repo, &["checkout", "--", "a.txt"]);
        checkout
    }

    fn git_in(&self, folder: &Path, args: &[&str]) -> String {
        support::fixture_git(&self.git.inherited, folder, args, &[])
    }

    fn changed(&self) -> Vec<String> {
        let place = self.isolated.folder("place").unwrap();
        let found = uncommitted_paths(&self.git, &self.repo, &place).expect("git said");
        found.iter().map(|path| String::from_utf8_lossy(path).into_owned()).collect()
    }

    /// Write a file's bytes again, leaving git's record of it stale.
    fn rewritten(&self, name: &str) -> Vec<u8> {
        let bytes = fs::read(self.repo.join(name)).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(self.repo.join(name), &bytes).unwrap();
        bytes
    }
}

#[test]
fn a_file_that_differs_from_its_blob_only_by_the_operators_line_endings_or_ident_is_unchanged() {
    let cases: [(&str, &str, &[(&str, &str)]); 3] =
        [("autocrlf", "", &[("core.autocrlf", "true")]), ("eol", "*.txt text eol=crlf\n", &[]), ("ident", "*.txt ident\n", &[])];
    for (name, attributes, settings) in cases {
        let checkout = Checkout::new(&format!("changes-{name}"), attributes, settings);
        let on_disk = checkout.rewritten("a.txt");
        assert_ne!(on_disk, b"one\n$Id$\ntwo\n", "{name}: git converted nothing");
        assert_eq!(checkout.changed(), Vec::<String>::new(), "{name}");
        let edited = String::from_utf8(on_disk).unwrap().replace("two", "TWO");
        fs::write(checkout.repo.join("a.txt"), edited).unwrap();
        assert_eq!(checkout.changed(), vec!["a.txt".to_string()], "{name}");
    }
}

#[test]
fn a_file_its_attributes_send_through_a_filter_is_read_as_changed() {
    let checkout = Checkout::new("changes-filter", "*.txt filter=same\n", &[("filter.same.clean", "cat"), ("filter.same.smudge", "cat")]);
    checkout.rewritten("a.txt");
    assert_eq!(checkout.changed(), vec!["a.txt".to_string()]);
}

#[test]
fn a_submodule_off_its_recorded_commit_is_changed_and_one_on_it_is_not() {
    let checkout = Checkout::new("changes-submodule", "", &[]);
    let inner = checkout.isolated.folder("inner").unwrap();
    checkout.git_in(&inner, &["init", "-q", "-b", "main"]);
    fs::write(inner.join("x.txt"), "x\n").unwrap();
    checkout.git_in(&inner, &["add", "x.txt"]);
    checkout.git_in(&inner, &["commit", "-q", "-m", "inner"]);
    checkout.git_in(&checkout.repo, &["-c", "protocol.file.allow=always", "submodule", "add", "-q", &inner.to_string_lossy(), "sub"]);
    checkout.git_in(&checkout.repo, &["commit", "-q", "-m", "with a submodule"]);
    assert_eq!(checkout.changed(), Vec::<String>::new());
    let sub = checkout.repo.join("sub");
    fs::write(sub.join("y.txt"), "y\n").unwrap();
    checkout.git_in(&sub, &["add", "y.txt"]);
    checkout.git_in(&sub, &["commit", "-q", "-m", "moves on"]);
    assert_eq!(checkout.changed(), vec!["sub".to_string()]);
}

#[test]
fn an_untracked_file_the_global_ignore_file_names_is_left_out() {
    let checkout = Checkout::new("changes-ignored", "", &[]);
    let ignore = checkout.isolated.folder("xdg/git").unwrap().join("ignore");
    fs::write(&ignore, "*.log\n").unwrap();
    fs::write(checkout.repo.join("build.log"), "noise\n").unwrap();
    fs::write(checkout.repo.join("notes.md"), "mine\n").unwrap();
    assert_eq!(checkout.changed(), vec!["notes.md".to_string()]);
}

/// A checkout with files under `kept/` and `far/`, made sparse with `options` to hold `kept/` alone.
fn sparse_checkout(name: &str, options: &[&str]) -> Checkout {
    let checkout = Checkout::new(name, "", &[]);
    for file in ["kept/a.js", "far/b.js", "far/deep/c.js"] {
        fs::create_dir_all(checkout.repo.join(file).parent().unwrap()).unwrap();
        fs::write(checkout.repo.join(file), "export default 1;\n").unwrap();
    }
    checkout.git_in(&checkout.repo, &["add", "-A"]);
    checkout.git_in(&checkout.repo, &["commit", "-q", "-m", "files"]);
    checkout.git_in(&checkout.repo, &[&["sparse-checkout", "set"], options].concat());
    assert!(checkout.repo.join("kept/a.js").exists() && !checkout.repo.join("far").exists(), "{name}");
    checkout
}

#[test]
fn a_file_a_sparse_checkout_leaves_out_is_unchanged_until_someone_changes_it() {
    let forms: [(&str, &[&str]); 3] = [("cone", &["--cone", "kept"]), ("sparse-index", &["--cone", "--sparse-index", "kept"]), ("patterns", &["--no-cone", "/*", "!/far/"])];
    for (name, options) in forms {
        let checkout = sparse_checkout(&format!("changes-left-out-{name}"), options);
        assert_eq!(checkout.changed(), Vec::<String>::new(), "{name}");

        checkout.git_in(&checkout.repo, &["rm", "-q", "--sparse", "--cached", "far/b.js"]);
        assert_eq!(checkout.changed(), ["far/b.js"], "{name}: a staged deletion");
        checkout.git_in(&checkout.repo, &["reset", "-q", "--soft", "HEAD"]);
        checkout.git_in(&checkout.repo, &["read-tree", "-m", "-u", "HEAD"]);

        fs::create_dir_all(checkout.repo.join("far")).unwrap();
        fs::write(checkout.repo.join("far/b.js"), "export default 2;\n").unwrap();
        assert_eq!(checkout.changed(), ["far/b.js"], "{name}: a file put back with other text");
    }
}

#[test]
fn a_file_marked_to_be_skipped_is_unchanged_while_it_is_missing() {
    let checkout = Checkout::new("changes-marked-to-be-skipped", "", &[]);
    fs::remove_file(checkout.repo.join("a.txt")).unwrap();
    assert_eq!(checkout.changed(), ["a.txt"]);
    checkout.git_in(&checkout.repo, &["update-index", "--skip-worktree", "a.txt"]);
    assert_eq!(checkout.changed(), Vec::<String>::new());
    fs::create_dir(checkout.repo.join("a.txt")).unwrap();
    fs::write(checkout.repo.join("a.txt/inside.txt"), "mine\n").unwrap();
    assert!(checkout.changed().contains(&"a.txt".to_string()));
}
