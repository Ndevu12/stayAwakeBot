//! Tests that the hooks judge every file a git folder kept apart from its working tree tracks, each under its own name,
//! where the disk takes two of the names for one.

#![cfg(unix)]

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::payload_repository::{NO_COMMIT, git, loader_line, saw};
use support::{Output, run_in, sandbox_path, sandbox_variables, variable};

const WORM: &str = "WORM DETECTED";
const CLEAN: &str = "module.exports = 1;\n";

/// A git folder kept apart from its working tree, and the sandbox both are in.
struct KeptApart {
    sandbox: Isolated,
    git_dir: PathBuf,
    tree: PathBuf,
}

impl KeptApart {
    fn new(name: &str) -> KeptApart {
        KeptApart::in_folder(name, "app.git")
    }

    /// Make the git folder at a place in the sandbox, beside the working tree `app` or in it.
    fn in_folder(name: &str, git_dir: &str) -> KeptApart {
        let sandbox = Isolated::new(name).unwrap();
        let root = fs::canonicalize(sandbox.root()).unwrap();
        let (git_dir, tree) = (root.join(git_dir), root.join("app"));
        fs::create_dir(&tree).unwrap();
        git(&sandbox, &root, &["init", "-q", "--bare", "-b", "main", git_dir.to_str().unwrap()]);
        git(&sandbox, &root, &["--git-dir", git_dir.to_str().unwrap(), "config", "core.bare", "false"]);
        KeptApart { sandbox, git_dir, tree }
    }

    fn git(&self, args: &[&str]) -> String {
        let options = [format!("--git-dir={}", self.git_dir.display()), format!("--work-tree={}", self.tree.display())];
        git(&self.sandbox, &self.tree, &[&[options[0].as_str(), options[1].as_str()], args].concat())
    }

    /// Store a text in the git folder, giving its object.
    fn stored(&self, text: &str) -> String {
        let written = self.sandbox.file("content", text.as_bytes()).unwrap();
        self.git(&["hash-object", "-w", "--no-filters", written.to_str().unwrap()])
    }

    /// Commit files under exactly these names, giving the commit.
    fn committed(&self, files: &[(&str, &str)]) -> String {
        for (name, text) in files {
            self.git(&["-c", "core.ignorecase=false", "update-index", "--add", "--cacheinfo", &format!("100644,{},{name}", self.stored(text))]);
        }
        self.git(&["commit", "-q", "-m", "files"]);
        self.git(&["rev-parse", "HEAD"])
    }

    /// Commit files and write each to the working tree, the last one last.
    fn checked_out(&self, files: &[(&str, &str)]) -> String {
        let commit = self.committed(files);
        for (name, _) in files {
            self.git(&["checkout-index", "-f", name]);
        }
        commit
    }

    /// Run the hook git runs when it moved from one commit to another.
    fn hook(&self, before: &str, after: &str) -> Output {
        let mut variables = sandbox_variables(&self.sandbox);
        variables.extend([variable("PATH", sandbox_path(&self.sandbox)), variable("GIT_CONFIG_NOSYSTEM", "1"), variable("GIT_DIR", &self.git_dir)]);
        run_in(Path::new(env!("CARGO_BIN_EXE_saw")), &["hook", "run", "post-checkout", before, after, "1"], &self.tree, &variables)
    }

    /// Tell whether the disk takes two names that differ in letter case for one.
    fn takes_two_names_for_one(&self) -> bool {
        self.tree.with_file_name("APP").exists()
    }
}

/// Give the text of each of two files, the payload in the one named.
fn with_the_payload_in<'t>(names: [&'t str; 2], payload: &str, sample: &'t str) -> [(&'t str, &'t str); 2] {
    names.map(|name| (name, if name == payload { sample } else { CLEAN }))
}

#[test]
fn a_payload_is_reported_under_its_own_name_where_the_disk_shows_something_else_there() {
    let sample = loader_line();
    let layouts = [["Tool.js", "tool.js"], ["Lib/kit.js", "lib/kit.js"], ["lib/KIT", "lib/kit/index.js"], ["lib/kit/index.js", "lib/KIT"]];
    for (at, names) in layouts.into_iter().enumerate() {
        for payload in names {
            for (git_dir, tree_in_the_settings) in [("app.git", false), ("app.git", true), ("app/.files", true)] {
                let app = KeptApart::in_folder(&format!("hidden-apart-{at}"), git_dir);
                if tree_in_the_settings {
                    app.git(&["config", "core.worktree", app.tree.to_str().unwrap()]);
                }
                app.committed(&with_the_payload_in(names, payload, &sample));
                app.git(&["reset", "-q", "--hard"]);
                let done = app.hook(NO_COMMIT, &app.git(&["rev-parse", "HEAD"]));
                assert!(done.said().contains(WORM) && done.said().contains(&format!("{payload}:1")), "{payload} of {names:?}: {}", done.said());
            }
        }
    }
}

#[test]
fn a_payload_that_arrives_later_in_a_file_another_one_hides_is_reported() {
    let app = KeptApart::new("hidden-apart-later");
    let first = app.checked_out(&[("Tool.js", CLEAN), ("tool.js", CLEAN)]);
    assert!(!app.hook(NO_COMMIT, &first).said().contains(WORM));
    let second = app.committed(&[("Tool.js", &loader_line())]);
    app.git(&["checkout-index", "-f", "Tool.js"]);
    app.git(&["checkout-index", "-f", "tool.js"]);
    let done = app.hook(&first, &second);
    assert!(done.said().contains(WORM) && done.said().contains("Tool.js:1"), "{}", done.said());
}

#[test]
fn a_file_the_disk_holds_under_its_own_name_is_judged_by_its_text_there() {
    let sample = loader_line();
    for (stored, on_disk) in [(sample.as_str(), CLEAN), (CLEAN, sample.as_str())] {
        let app = KeptApart::new("hidden-apart-edited");
        let commit = app.checked_out(&[("Tool.js", CLEAN), ("tool.js", CLEAN), ("edited.js", stored)]);
        fs::write(app.tree.join("edited.js"), on_disk).unwrap();
        let said = app.hook(NO_COMMIT, &commit).said();
        assert_eq!((said.contains(WORM), said.contains("edited.js")), (on_disk == sample, on_disk == sample), "{said}");
    }
}

#[test]
fn the_text_on_the_disk_is_judged_beside_the_file_it_hides() {
    let app = KeptApart::new("hidden-apart-shown");
    let commit = app.checked_out(&[("Tool.js", CLEAN), ("tool.js", CLEAN)]);
    fs::write(app.tree.join("tool.js"), loader_line()).unwrap();
    let said = app.hook(NO_COMMIT, &commit).said();
    assert!(said.contains(WORM) && said.contains("tool.js:1"), "{said}");
}

#[test]
fn a_repository_the_working_tree_names_by_itself_has_no_say_in_what_is_judged() {
    let sample = loader_line();
    for (given, named_by_the_tree) in [(sample.as_str(), CLEAN), (CLEAN, sample.as_str())] {
        let app = KeptApart::new("hidden-apart-own-git");
        git(&app.sandbox, &app.tree, &["init", "-q", "-b", "main"]);
        let inside = KeptApart { git_dir: app.tree.join(".git"), tree: app.tree.clone(), sandbox: Isolated::new("hidden-apart-content").unwrap() };
        inside.committed(&[("Tool.js", named_by_the_tree), ("tool.js", CLEAN)]);
        let commit = app.checked_out(&[("Tool.js", given), ("tool.js", CLEAN)]);
        let said = app.hook(NO_COMMIT, &commit).said();
        assert_eq!(said.contains(WORM), given == sample, "{said}");
    }
}

#[test]
fn a_folder_with_a_hidden_file_git_cannot_give_is_not_called_clean() {
    let app = KeptApart::new("hidden-apart-lost");
    let commit = app.checked_out(&[("Tool.js", "module.exports = 2;\n"), ("tool.js", CLEAN)]);
    let object = app.stored("module.exports = 2;\n");
    fs::remove_file(app.git_dir.join("objects").join(&object[..2]).join(&object[2..])).unwrap();
    let said = app.hook(NO_COMMIT, &commit).said();
    assert_eq!(said.contains("not known to be clean"), app.takes_two_names_for_one(), "{said}");
}

#[test]
fn a_scan_of_the_working_tree_reads_what_the_disk_shows() {
    let app = KeptApart::new("hidden-apart-scan");
    app.checked_out(&[("Tool.js", &loader_line()), ("tool.js", CLEAN)]);
    let shown = String::from_utf8_lossy(&saw(&app.sandbox, &app.tree, &["scan", "."], None).stdout).into_owned();
    assert_eq!(shown.contains("Tool.js"), !app.takes_two_names_for_one(), "{shown}");
}
