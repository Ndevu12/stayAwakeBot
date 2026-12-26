//! Tests that a fix's folder holds each file with its stored content, and that its commit names only the files it changed.

#[path = "../../saw-git/tests/support/mod.rs"]
mod support;

use std::ffi::OsStr;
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

/// Give a sandbox folder the way a person names it on Windows, without the `\\?\` git cannot open.
fn as_typed(folder: PathBuf) -> PathBuf {
    folder.to_str().and_then(|text| text.strip_prefix(r"\\?\")).map_or_else(|| folder.clone(), PathBuf::from)
}

struct Place {
    isolated: Isolated,
    git: Git,
    repo: PathBuf,
}

impl Place {
    /// Make a repository whose one commit stores these files.
    fn storing(name: &str, files: &[(&str, &str)]) -> Place {
        Place::storing_in(OsStr::new("repo"), name, files)
    }

    /// Make a repository in a folder of this name whose one commit stores these files.
    fn storing_in(folder: &OsStr, name: &str, files: &[(&str, &str)]) -> Place {
        let isolated = Isolated::new(name).unwrap();
        let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
        let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
        let repo = as_typed(isolated.root().to_path_buf()).join(folder);
        std::fs::create_dir_all(&repo).unwrap();
        let place = Place { isolated, git, repo };
        place.run(&["init", "-q", "-b", "main"]);
        for (path, content) in files {
            std::fs::write(place.repo.join(".git/content"), content).unwrap();
            let id = place.run(&["hash-object", "-w", "--no-filters", ".git/content"]);
            place.run(&["-c", "core.ignorecase=false", "update-index", "--add", "--cacheinfo", &format!("100644,{id},{path}")]);
        }
        place.run(&["-c", "user.name=T", "-c", "user.email=t@t.test", "commit", "-q", "-m", "first"]);
        place
    }

    fn run(&self, args: &[&str]) -> String {
        support::fixture_git(&self.git.inherited, &self.repo, args, &[]).trim().to_string()
    }

    /// Write the stored object of a path again, naming this size before this content.
    fn stored_naming(&self, path: &str, size: u64, content: &str) {
        let id = self.run(&["rev-parse", &format!("main:{path}")]);
        let object = self.repo.join(".git/objects").join(&id[..2]).join(&id[2..]);
        let mut packed = ZlibEncoder::new(Vec::new(), Compression::default());
        packed.write_all(format!("blob {size}\0{content}").as_bytes()).unwrap();
        std::fs::remove_file(&object).unwrap();
        std::fs::write(object, packed.finish().unwrap()).unwrap();
    }

    /// Open the fix's folder, hand its files to a check, then change one and give the paths its commit changes.
    fn paths_committed(&self, changed: &str, check: impl Fn(&dyn Fn(&str) -> String)) -> String {
        self.committed_after(|place_of| {
            check(&|path| std::fs::read_to_string(place_of(path)).unwrap());
            std::fs::write(place_of(changed), "cleaned\n").unwrap();
        })
    }

    /// Open the fix's folders, act on them through each file's place and give the paths the commit changes.
    fn committed_after(&self, act: impl Fn(&dyn Fn(&str) -> PathBuf)) -> String {
        let scratch = Scratch::new(as_typed(self.isolated.folder("scratch").unwrap()), as_typed(self.isolated.folder("scratch/kept").unwrap()));
        let mut fix = FixCheckout::open(&self.git, &scratch, &self.repo, BRANCH, "main").unwrap();
        act(&|path| fix.folders().holding(&path.into()).dir.join(path));
        assert!(fix.commit("clean"));
        self.run(&["diff", "--name-only", "main", BRANCH])
    }
}

#[test]
fn a_file_is_the_stored_one_when_another_object_carries_a_record_for_it() {
    let larger = "filler ".repeat(900);
    let place = Place::storing("fix-false-size", &[("config.mjs", STORED), ("notes.txt", &larger)]);
    let id = place.run(&["rev-parse", "main:config.mjs"]);
    place.stored_naming("notes.txt", larger.len() as u64, &format!("{larger}\n{id} blob {}\n{OTHER}", OTHER.len()));
    let committed = place.paths_committed("config.mjs", |read| assert_eq!(read("config.mjs"), STORED));
    assert!(committed.lines().any(|path| path == "config.mjs"), "{committed}");
}

#[test]
fn a_fix_opens_its_folder_when_an_object_names_a_size_no_file_has() {
    let place = Place::storing("fix-size-past-any", &[("config.mjs", STORED), ("notes.txt", OTHER)]);
    place.stored_naming("notes.txt", u64::MAX, OTHER);
    let committed = place.paths_committed("config.mjs", |read| assert_eq!(read("config.mjs"), STORED));
    assert!(committed.lines().any(|path| path == "config.mjs"), "{committed}");
}

#[test]
fn of_two_names_one_disk_may_hold_as_one_only_the_changed_one_is_committed() {
    let larger = "filler ".repeat(900);
    let place = Place::storing("fix-names-alike", &[("Config.mjs", &larger), ("config.mjs", STORED)]);
    let committed = place.paths_committed("config.mjs", |read| assert_eq!([read("Config.mjs"), read("config.mjs")], [larger.as_str(), STORED]));
    assert_eq!(committed, "config.mjs");
    let removed = Place::storing("fix-names-alike-removed", &[("Config.mjs", &larger), ("config.mjs", STORED)]);
    assert_eq!(removed.committed_after(|place_of| std::fs::remove_file(place_of("config.mjs")).unwrap()), "config.mjs");
}

#[test]
fn a_folder_stored_in_two_spellings_is_committed_in_the_stored_ones() {
    let place = Place::storing("fix-folders-alike", &[("Docs/one.txt", STORED), ("docs/two.txt", OTHER)]);
    let committed = place.paths_committed("docs/two.txt", |read| assert_eq!([read("Docs/one.txt"), read("docs/two.txt")], [STORED, OTHER]));
    assert_eq!(committed, "docs/two.txt");
}

#[test]
fn files_alike_are_each_written_and_only_the_changed_one_is_committed() {
    let place = Place::storing("fix-files-alike", &[("a.txt", STORED), ("b.txt", STORED), ("c.txt", ""), ("d.txt", OTHER)]);
    let committed = place.paths_committed("b.txt", |read| assert_eq!([read("a.txt"), read("b.txt"), read("c.txt"), read("d.txt")], [STORED, STORED, "", OTHER]));
    assert_eq!(committed, "b.txt");
}

#[test]
fn names_one_disk_may_hold_as_one_are_each_held_and_removed_under_their_own() {
    let files = [("Docs/a.txt", "one\n"), ("Docs/n.txt", "two\n"), ("README.md", STORED), ("Readme.md", OTHER), ("docs/a.txt", "three\n"), ("readme.md", "four\n"), ("side", "a file\n"), ("Side/x.txt", "five\n")];
    let place = Place::storing("fix-names-three", &files);
    for (gone, _) in files {
        let committed = place.committed_after(|place_of| {
            for (path, content) in files {
                assert_eq!(std::fs::read_to_string(place_of(path)).unwrap(), content, "{path}");
            }
            std::fs::remove_file(place_of(gone)).unwrap();
        });
        assert_eq!(committed, gone);
        place.run(&["update-ref", "-d", &format!("refs/heads/{BRANCH}")]);
    }
}

/// Check that a fix's folder has the name of the repository's, and that removing it leaves nothing of it.
fn assert_named_alike(folder: &OsStr, sandbox: &str) {
    let place = Place::storing_in(folder, sandbox, &[("config.mjs", STORED)]);
    let scratch = Scratch::new(as_typed(place.isolated.folder("scratch").unwrap()), as_typed(place.isolated.folder("scratch/kept").unwrap()));
    let fix = FixCheckout::open(&place.git, &scratch, &place.repo, BRANCH, "main").unwrap();
    let dir = fix.folders().first().dir.clone();
    assert_eq!(dir.file_name(), Some(folder));
    assert_eq!(std::fs::read_to_string(dir.join("config.mjs")).unwrap(), STORED);
    fix.remove();
    assert!(!dir.parent().unwrap().exists());
}

#[test]
fn a_fix_folder_has_the_name_of_the_repository_folder() {
    assert_named_alike(OsStr::new("a repository"), "fix-folder-name");
    assert_named_alike(OsStr::new("node_modules"), "fix-folder-name-of-an-install");
}

#[cfg(target_os = "linux")]
#[test]
fn a_fix_folder_has_a_name_that_is_not_text_or_is_the_longest_one() {
    use std::os::unix::ffi::OsStrExt;
    assert_named_alike(OsStr::from_bytes(b"re\xffpo"), "fix-folder-name-no-text");
    assert_named_alike(OsStr::new(&"n".repeat(255)), "fix-folder-name-long");
}
