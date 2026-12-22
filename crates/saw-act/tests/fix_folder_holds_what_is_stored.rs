//! Tests that a fix's folder holds each file with its stored content, and that its commit names only the files it changed.

#[path = "../../saw-git/tests/support/mod.rs"]
mod support;

use std::io::Write;
use std::path::PathBuf;

use flate2::Compression;
use flate2::write::ZlibEncoder;
use saw_act::fix::FixCheckout;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::scratch::Scratch;

const BRANCH: &str = "security/auto-clean-main";
const STORED: &str = "the stored content\n";
const OTHER: &str = "another content\n";

struct Place {
    isolated: Isolated,
    git: Git,
    repo: PathBuf,
}

impl Place {
    /// Make a repository whose one commit stores these files.
    fn storing(name: &str, files: &[(&str, &str)]) -> Place {
        let isolated = Isolated::new(name).unwrap();
        let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
        let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
        let repo = isolated.folder("repo").unwrap();
        let place = Place { isolated, git, repo };
        place.run(&["init", "-q", "-b", "main"]);
        for (path, content) in files {
            let held = place.isolated.file("content", content.as_bytes()).unwrap();
            let id = place.run(&["hash-object", "-w", &held.display().to_string()]);
            place.run(&["-c", "core.ignorecase=false", "update-index", "--add", "--cacheinfo", &format!("100644,{id},{path}")]);
        }
        place.run(&["-c", "user.name=T", "-c", "user.email=t@t.test", "commit", "-q", "-m", "first"]);
        place
    }

    fn run(&self, args: &[&str]) -> String {
        support::fixture_git(&self.git.inherited, &self.repo, args, &[]).trim().to_string()
    }

    /// Write the stored object of a path again, with bytes after the size it names.
    fn followed_by(&self, path: &str, content: &str, more: &str) {
        let id = self.run(&["rev-parse", &format!("main:{path}")]);
        let object = self.repo.join(".git/objects").join(&id[..2]).join(&id[2..]);
        let mut packed = ZlibEncoder::new(Vec::new(), Compression::default());
        packed.write_all(format!("blob {}\0{content}{more}", content.len()).as_bytes()).unwrap();
        std::fs::remove_file(&object).unwrap();
        std::fs::write(object, packed.finish().unwrap()).unwrap();
    }

    /// Open the fix's folder, hand its files to a check, then change one and give the paths its commit changes.
    fn paths_committed(&self, changed: &str, check: impl Fn(&dyn Fn(&str) -> String)) -> String {
        let scratch = Scratch::new(self.isolated.folder("scratch").unwrap(), self.isolated.folder("scratch/kept").unwrap());
        let mut fix = FixCheckout::open(&self.git, &scratch, &self.repo, BRANCH, "main").unwrap();
        let folder = fix.dir.clone();
        check(&|path| std::fs::read_to_string(folder.join(path)).unwrap());
        std::fs::write(folder.join(changed), "cleaned\n").unwrap();
        assert!(fix.commit("clean"));
        self.run(&["diff", "--name-only", "main", BRANCH])
    }
}

#[test]
fn a_file_is_the_stored_one_when_another_object_carries_a_record_for_it() {
    let larger = "filler ".repeat(900);
    let place = Place::storing("fix-false-size", &[("config.mjs", STORED), ("notes.txt", &larger)]);
    let id = place.run(&["rev-parse", "main:config.mjs"]);
    place.followed_by("notes.txt", &larger, &format!("\n{id} blob {}\n{OTHER}", OTHER.len()));
    let committed = place.paths_committed("config.mjs", |read| assert_eq!(read("config.mjs"), STORED));
    assert!(committed.lines().any(|path| path == "config.mjs"), "{committed}");
}

#[test]
fn of_two_names_one_disk_may_hold_as_one_the_last_is_kept() {
    let larger = "filler ".repeat(900);
    let place = Place::storing("fix-names-alike", &[("Config.mjs", &larger), ("config.mjs", STORED)]);
    let committed = place.paths_committed("config.mjs", |read| assert_eq!(read("config.mjs"), STORED));
    assert!(committed.lines().any(|path| path == "config.mjs"), "{committed}");
}

#[test]
fn files_alike_are_each_written_and_only_the_changed_one_is_committed() {
    let place = Place::storing("fix-files-alike", &[("a.txt", STORED), ("b.txt", STORED), ("c.txt", ""), ("d.txt", OTHER)]);
    let committed = place.paths_committed("b.txt", |read| assert_eq!([read("a.txt"), read("b.txt"), read("c.txt"), read("d.txt")], [STORED, STORED, "", OTHER]));
    assert_eq!(committed, "b.txt");
}
