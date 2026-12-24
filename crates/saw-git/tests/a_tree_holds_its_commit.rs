//! Tests that a working tree git wrote in the same moment as its index holds its commit, and that a
//! file changed in that moment does not pass for the one the commit holds.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use saw_git::working_tree::holds_its_commit;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

mod support;

/// Write a path in the form git for Windows takes: `C:\x` for `\\?\C:\x`.
fn as_git_takes(path: &Path) -> PathBuf {
    path.to_string_lossy().strip_prefix(r"\\?\").map_or_else(|| path.to_path_buf(), PathBuf::from)
}

/// Make a folder in the sandbox and give its path in the form git takes.
fn folder_in(isolated: &Isolated, relative: &str) -> PathBuf {
    as_git_takes(&isolated.folder(relative).unwrap())
}

/// A clone whose index is no newer than any of its files.
struct Clone {
    isolated: Isolated,
    git: Git,
    repo: PathBuf,
}

impl Clone {
    fn of(name: &str, files: &[(&str, &[u8])], settings: &[(&str, &str)]) -> Clone {
        let isolated = Isolated::new(name).unwrap();
        let folders = Folders { empty_hooks: folder_in(&isolated, "hooks"), neutral: folder_in(&isolated, "neutral/dir") };
        let variables = isolated.sandbox().env().os_variables().iter().map(|(name, value)| (name.clone(), as_git_takes(Path::new(value)).into_os_string()));
        let git = Git::new(folders, variables.collect());
        let origin = folder_in(&isolated, "origin");
        let clone = Clone { repo: folder_in(&isolated, "clones").join("repo"), isolated, git };
        clone.git_in(&origin, &["init", "-q", "-b", "main"]);
        clone.git_in(&origin, &["config", "core.autocrlf", "false"]);
        for (path, content) in files {
            fs::create_dir_all(origin.join(path).parent().unwrap()).unwrap();
            fs::write(origin.join(path), content).unwrap();
        }
        clone.git_in(&origin, &["add", "-A"]);
        clone.git_in(&origin, &["commit", "-q", "-m", "first"]);
        clone.git_in(&origin, &["clone", "-q", "--no-checkout", &origin.to_string_lossy(), &clone.repo.to_string_lossy()]);
        for (key, value) in [("core.autocrlf", "false")].iter().chain(settings) {
            clone.git_in(&clone.repo, &["config", key, value]);
        }
        clone.git_in(&clone.repo, &["checkout", "-q", "main"]);
        clone.index_as_old_as_the_files();
        clone
    }

    fn git_in(&self, folder: &Path, args: &[&str]) -> String {
        support::fixture_git(&self.git.inherited, folder, args, &[])
    }

    fn index_as_old_as_the_files(&self) {
        let index = fs::File::options().write(true).open(self.repo.join(".git/index")).unwrap();
        index.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1)).unwrap();
    }

    #[cfg(unix)]
    fn index_newer_than_the_files(&self) {
        let index = fs::File::options().write(true).open(self.repo.join(".git/index")).unwrap();
        index.set_modified(SystemTime::now() + Duration::from_secs(60)).unwrap();
    }

    fn write(&self, path: &str, content: &[u8]) {
        fs::write(self.repo.join(path), content).unwrap();
    }

    fn read(&self, path: &str) -> Vec<u8> {
        fs::read(self.repo.join(path)).unwrap()
    }

    fn holds(&self) -> Option<bool> {
        holds_its_commit(&self.git, &self.repo, &self.git_in(&self.repo, &["rev-parse", "HEAD"]))
    }
}

const FILES: [(&str, &[u8]); 3] = [("a.js", b"module.exports = 1;\n"), ("lib/b.js", b"module.exports = 2;\r\n"), ("empty", b"")];

#[test]
fn a_clone_written_in_one_moment_holds_its_commit() {
    assert_eq!(Clone::of("holds-as-written", &FILES, &[]).holds(), Some(true));
}

#[test]
fn a_file_changed_in_that_moment_is_told_from_the_committed_one() {
    let changes: [(&str, &dyn Fn(&Clone)); 5] = [
        ("same-size", &|clone| clone.write("a.js", b"module.exports = 9;\n")),
        ("other-size", &|clone| clone.write("a.js", b"module.exports = 10;\n")),
        ("line-ending", &|clone| clone.write("a.js", b"module.exports = 1;\r\n")),
        ("empty-one-filled", &|clone| clone.write("empty", b"x\n")),
        ("deleted", &|clone| fs::remove_file(clone.repo.join("lib/b.js")).unwrap()),
    ];
    for (name, change) in changes {
        let clone = Clone::of(&format!("holds-{name}"), &FILES, &[]);
        change(&clone);
        assert_eq!(clone.holds(), Some(false), "{name}");
    }
}

#[test]
fn a_file_git_wrote_in_another_form_holds_its_commit_until_it_is_changed() {
    let cases: [(&str, &[u8], &[(&str, &str)]); 4] = [
        ("autocrlf", b"", &[("core.autocrlf", "true")]),
        ("eol", b"*.txt text eol=crlf\n", &[]),
        ("ident", b"*.txt ident\n", &[]),
        ("utf-16", b"*.txt working-tree-encoding=UTF-16LE\n", &[]),
    ];
    let stored = b"one\n$Id$\ntwo\n";
    for (name, attributes, settings) in cases {
        let clone = Clone::of(&format!("holds-{name}"), &[(".gitattributes", attributes), ("a.txt", if name == "utf-16" { b"o\0n\0e\0\n\0" } else { stored })], settings);
        let written = clone.read("a.txt");
        assert!(name == "utf-16" || written != stored, "{name}: git converted nothing");
        assert_eq!(clone.holds(), Some(true), "{name}");
        let edited: Vec<u8> = written.iter().map(|byte| if *byte == b'o' { b'O' } else { *byte }).collect();
        clone.write("a.txt", &edited);
        assert_eq!(clone.holds(), Some(false), "{name}, edited");
    }
}

#[test]
fn a_file_with_other_line_endings_is_modified_where_git_says_so() {
    let clone = Clone::of("holds-no-size", &FILES, &[]);
    let id = clone.git_in(&clone.repo, &["rev-parse", "HEAD:a.js"]);
    clone.git_in(&clone.repo, &["update-index", "--cacheinfo", &format!("100644,{id},a.js")]);
    clone.index_as_old_as_the_files();
    assert_eq!(clone.holds(), Some(true), "its bytes are the committed ones");
    clone.write("a.js", b"module.exports = 1;\r\n");
    assert_eq!(clone.holds(), Some(false), "git would call it modified");
}

#[test]
fn an_empty_setting_of_the_repository_counts_before_the_operators_own() {
    let clone = Clone::of("holds-empty-setting", &[("a.txt", b"one\ntwo\n")], &[]);
    clone.git_in(&clone.repo, &["config", "--global", "core.autocrlf", "true"]);
    clone.git_in(&clone.repo, &["config", "core.autocrlf", ""]);
    clone.git_in(&clone.repo, &["read-tree", "HEAD"]);
    clone.index_as_old_as_the_files();
    clone.write("a.txt", b"one\r\ntwo\r\n");
    assert_eq!(clone.holds(), Some(false), "git takes the empty setting as false");
    clone.git_in(&clone.repo, &["config", "--unset", "core.autocrlf"]);
    assert_eq!(clone.holds(), Some(true), "the operator's own setting counts");
}

#[test]
fn a_file_git_no_longer_converts_is_modified_once_its_details_change() {
    let clone = Clone::of("holds-setting-changed", &[("a.txt", b"one\ntwo\n")], &[("core.autocrlf", "true")]);
    assert_eq!(clone.holds(), Some(true));
    clone.git_in(&clone.repo, &["config", "core.autocrlf", "false"]);
    clone.write("a.txt", b"one\r\ntwo\r\n");
    assert_eq!(clone.holds(), Some(false));
}

#[test]
fn an_attributes_file_is_read_under_the_very_name_the_settings_give() {
    let clone = Clone::of("holds-odd-name", &[("a.txt", b"one\ntwo\n")], &[("core.autocrlf", "true")]);
    let odd_name = if cfg!(windows) { " attributes" } else { "attributes " };
    let named = folder_in(&clone.isolated, "settings").join(odd_name);
    fs::write(&named, "*.txt -text\n").unwrap();
    clone.git_in(&clone.repo, &["config", "core.attributesFile", &named.to_string_lossy()]);
    clone.git_in(&clone.repo, &["read-tree", "HEAD"]);
    clone.write("a.txt", b"one\r\ntwo\r\n");
    assert_eq!(clone.holds(), Some(false));
}

#[test]
fn a_staged_change_to_a_committed_path_counts_and_a_new_path_does_not() {
    let clone = Clone::of("holds-staged", &FILES, &[]);
    clone.write("new.js", b"x\n");
    clone.git_in(&clone.repo, &["add", "new.js"]);
    assert_eq!(clone.holds(), Some(true), "the commit has no such path");
    clone.git_in(&clone.repo, &["rm", "-q", "--cached", "empty"]);
    clone.git_in(&clone.repo, &["add", "-N", "empty"]);
    assert_eq!(clone.holds(), Some(false), "removed, and only meant to be added");
}

#[test]
fn a_commit_naming_one_file_twice_is_not_held() {
    let clone = Clone::of("holds-twice", &FILES, &[]);
    let blobs = ["HEAD:a.js", "HEAD:empty"].map(|name| clone.git_in(&clone.repo, &["rev-parse", name]));
    let mut tree = Vec::new();
    for blob in &blobs {
        tree.extend(b"100644 a.js\0");
        tree.extend((0..blob.len()).step_by(2).map(|at| u8::from_str_radix(&blob[at..at + 2], 16).unwrap()));
    }
    let raw = folder_in(&clone.isolated, "raw").join("tree");
    fs::write(&raw, tree).unwrap();
    let tree = clone.git_in(&clone.repo, &["hash-object", "-t", "tree", "--literally", "-w", &raw.to_string_lossy()]);
    let commit = clone.git_in(&clone.repo, &["commit-tree", "-m", "twice", &tree]);
    clone.git_in(&clone.repo, &["reset", "-q", "--hard", &commit]);
    assert_eq!(clone.holds(), Some(false));
}

#[test]
fn the_index_is_left_as_it_was() {
    let clone = Clone::of("holds-writes-nothing", &FILES, &[]);
    let index = clone.repo.join(".git/index");
    let before = (fs::read(&index).unwrap(), fs::metadata(&index).unwrap().modified().unwrap());
    assert_eq!(clone.holds(), Some(true));
    assert_eq!((fs::read(&index).unwrap(), fs::metadata(&index).unwrap().modified().unwrap()), before);
}

#[test]
fn a_submodule_place_holds_an_empty_folder_until_it_is_checked_out() {
    let clone = Clone::of("holds-submodule", &FILES, &[]);
    let commit = clone.git_in(&clone.repo, &["rev-parse", "HEAD"]);
    let origin = folder_in(&clone.isolated, "origin");
    clone.git_in(&origin, &["update-index", "--add", "--cacheinfo", &format!("160000,{commit},sub")]);
    clone.git_in(&origin, &["commit", "-q", "-m", "a submodule"]);
    clone.git_in(&clone.repo, &["pull", "-q", "--ff-only"]);
    clone.index_as_old_as_the_files();
    assert_eq!(clone.holds(), Some(true), "as git clones it");
    fs::remove_dir(clone.repo.join("sub")).unwrap();
    assert_eq!(clone.holds(), Some(false), "its folder is gone");
    clone.write("sub", b"x\n");
    assert_eq!(clone.holds(), Some(false), "a file is in its place");
    fs::remove_file(clone.repo.join("sub")).unwrap();
    fs::create_dir_all(clone.repo.join("sub/.git")).unwrap();
    assert_eq!(clone.holds(), Some(false), "a repository is checked out there");
}

#[test]
fn no_program_the_repository_or_the_operator_names_starts() {
    let clone = Clone::of("holds-starts-nothing", &[(".gitattributes", b"*.txt filter=mine\n*.md filter=theirs diff=mine\n"), ("a.txt", b"one\n"), ("b.md", b"one\n")], &[]);
    let started = folder_in(&clone.isolated, "started").join("program");
    let command = format!("touch '{}' && cat", started.to_string_lossy().replace('\\', "/"));
    for key in ["filter.mine.clean", "filter.mine.process", "core.fsmonitor", "diff.mine.textconv", "diff.external"] {
        clone.git_in(&clone.repo, &["config", key, &command]);
    }
    for key in ["filter.theirs.clean", "filter.theirs.process", "core.fsmonitor", "core.pager"] {
        clone.git_in(&clone.repo, &["config", "--global", key, &command]);
    }
    clone.git_in(&clone.repo, &["config", "--global", "filter.theirs.required", "true"]);
    assert_eq!(clone.holds(), Some(true), "the committed bytes are on disk");
    clone.write("a.txt", b"two\n");
    assert_eq!(clone.holds(), Some(false));
    clone.write("a.txt", b"one\n");
    clone.write("b.md", b"two\n");
    assert_eq!(clone.holds(), Some(false));
    assert!(!started.exists(), "a program ran");
}

#[cfg(unix)]
#[test]
fn a_link_and_an_executable_file_are_compared_as_git_records_them() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let clone = Clone::of("holds-links", &FILES, &[]);
    let origin = folder_in(&clone.isolated, "origin");
    symlink("a.js", origin.join("link")).unwrap();
    clone.git_in(&origin, &["add", "link"]);
    clone.git_in(&origin, &["commit", "-q", "-m", "a link"]);
    clone.git_in(&clone.repo, &["pull", "-q", "--ff-only"]);
    clone.index_as_old_as_the_files();
    assert_eq!(clone.holds(), Some(true));
    let link = clone.repo.join("link");
    fs::remove_file(&link).unwrap();
    symlink("b.js", &link).unwrap();
    assert_eq!(clone.holds(), Some(false), "a link to another file");
    fs::remove_file(&link).unwrap();
    clone.write("link", b"a.js");
    assert_eq!(clone.holds(), Some(false), "a file in the place of a link");
    fs::remove_file(&link).unwrap();
    symlink("a.js", &link).unwrap();
    assert_eq!(clone.holds(), Some(true), "the same link made again");
    fs::set_permissions(clone.repo.join("a.js"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(clone.holds(), Some(false), "made executable");
    clone.git_in(&clone.repo, &["config", "core.fileMode", "false"]);
    clone.index_as_old_as_the_files();
    assert_eq!(clone.holds(), Some(true), "the executable bit is not git's to keep here");
}

#[cfg(unix)]
#[test]
fn a_file_reached_through_a_link_is_not_the_committed_one() {
    let clone = Clone::of("holds-through-a-link", &FILES, &[]);
    let elsewhere = folder_in(&clone.isolated, "elsewhere").join("lib");
    fs::rename(clone.repo.join("lib"), &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, clone.repo.join("lib")).unwrap();
    assert_eq!(clone.holds(), Some(false));
    clone.index_newer_than_the_files();
    assert_eq!(clone.holds(), Some(false), "git's record of the file still fits it");
}
