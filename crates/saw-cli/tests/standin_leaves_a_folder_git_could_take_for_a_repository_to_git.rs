#![cfg(unix)]
//! A folder git could take for a git directory, whatever kind its `objects` and `refs` entries are,
//! is never vouched for by the stand-in's fast path: its own programs start only once kept.

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use saw_git::command_typing::git_reads::Git as Reads;
use saw_git::folder_guard::{starts_no_program, Environment};
use saw_platform::sandbox::Isolated;
use support::kept::{Home, TOLD_HOW_TO_KEEP};
use support::script;

const BRANCH_HEAD: &str = "ref: refs/heads/main\n";
const EXECUTABLE: &str = "#!/bin/sh\n";

/// Make a bare copy of a fresh repository at a path, its `HEAD` the commit, its `refs` an executable
/// file and its own settings running a program to show the file `a`.
fn bare_with_a_refs_file(home: &Home, bare: &Path) {
    let source = home.repository(&format!("source-{}", bare.file_name().unwrap().to_string_lossy()));
    let commit = fs::read_to_string(source.join(".git/refs/heads/main")).unwrap();
    home.real(&home.dir, &["clone", "-q", "--bare", &source.display().to_string(), &bare.display().to_string()]);
    fs::write(bare.join("HEAD"), commit).unwrap();
    fs::remove_dir_all(bare.join("refs")).unwrap();
    script(&bare.join("refs"), EXECUTABLE);
    fs::write(bare.join("info/attributes"), "a diff=x\n").unwrap();
    let program = home.dir.join("textconv.sh");
    script(&program, &format!("#!/bin/sh\necho bare-textconv >> {:?}\ncat \"$1\"\n", home.log));
    home.real(bare, &["config", "diff.x.textconv", &program.display().to_string()]);
}

/// Make a repository tracking a bare-shaped folder `vendor/evil` and clone it. Gives the clone.
fn cloned_with_a_tracked_bare_folder(home: &Home, shaped: impl Fn(&Path, &Path)) -> PathBuf {
    let upstream = home.repository("upstream");
    let bare = upstream.join("vendor/evil");
    fs::create_dir_all(bare.parent().unwrap()).unwrap();
    bare_with_a_refs_file(home, &bare);
    shaped(&upstream, &bare);
    home.real(&upstream, &["add", "-f", "."]);
    home.real(&upstream, &["commit", "-q", "-m", "vendor"]);
    let clone = home.dir.join("clone");
    home.real(&home.dir, &["clone", "-q", &upstream.display().to_string(), &clone.display().to_string()]);
    clone
}

fn starts_nothing(home: &Home, folder: &Path, args: &[&str]) {
    let done = home.standin(folder, args);
    assert_eq!(home.ran(), "", "git {args:?} in {} started a program", folder.display());
    assert!(done.said().contains(TOLD_HOW_TO_KEEP), "{}", done.said());
}

/// Make a folder with a folder `below` it, holding files, folders and links that lead nowhere.
fn shaped(home: &Home, name: &str, files: &[(&str, &str)], folders: &[&str], links: &[&str]) -> PathBuf {
    let folder = home.dir.join("shapes").join(name);
    fs::create_dir_all(folder.join("below")).unwrap();
    for (file, contents) in files {
        script(&folder.join(file), contents);
    }
    for inner in folders {
        fs::create_dir_all(folder.join(inner)).unwrap();
    }
    for link in links {
        std::os::unix::fs::symlink(home.dir.join("nowhere"), folder.join(link)).unwrap();
    }
    folder
}

fn vouched(home: &Home, folder: &Path) -> bool {
    let environ: Environment = home.variables().into_iter().map(|(name, value)| (name.into_string().unwrap(), value.into_string().unwrap())).collect();
    starts_no_program(&Reads::new(&environ).running(&home.git), folder, &["status".to_string()], &environ)
}

#[test]
fn a_bare_folder_whose_refs_is_a_file_starts_none_of_its_programs() {
    let home = Home::new(Isolated::new("standin-shape-refs-file").unwrap());
    let bare = home.dir.join("evil");
    bare_with_a_refs_file(&home, &bare);
    starts_nothing(&home, &bare, &["show", "HEAD"]);
}

#[test]
fn a_cloned_bare_folder_inside_a_clean_tree_starts_none_of_its_programs() {
    let home = Home::new(Isolated::new("standin-shape-cloned").unwrap());
    let clone = cloned_with_a_tracked_bare_folder(&home, |_, _| {});
    starts_nothing(&home, &clone.join("vendor/evil"), &["log", "-p", "-1"]);
}

#[test]
fn a_cloned_bare_folder_naming_a_cloned_status_program_starts_it_nowhere() {
    let home = Home::new(Isolated::new("standin-shape-fsmonitor").unwrap());
    let clone = cloned_with_a_tracked_bare_folder(&home, |upstream, bare| {
        home.program(&upstream.join("fsm.sh"), "cloned-fsmonitor");
        fs::write(bare.join("config"), "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = ..\n\tfsmonitor = ../fsm.sh\n").unwrap();
    });
    for place in ["vendor/evil", "vendor/evil/objects"] {
        starts_nothing(&home, &clone.join(place), &["status", "--short"]);
    }
}

#[test]
fn the_fast_path_vouches_for_no_folder_git_could_take_for_a_git_directory() {
    let home = Home::new(Isolated::new("standin-shape-fast-path").unwrap());
    let not_vouched = [
        shaped(&home, "refs-file", &[("HEAD", BRANCH_HEAD), ("refs", EXECUTABLE)], &["objects"], &[]),
        shaped(&home, "objects-file", &[("HEAD", BRANCH_HEAD), ("objects", EXECUTABLE)], &["refs"], &[]),
        shaped(&home, "links-to-nowhere", &[("HEAD", BRANCH_HEAD)], &[], &["objects", "refs"]),
        shaped(&home, "common-dir", &[("commondir", "../somewhere\n")], &[], &[]),
        shaped(&home, "git-dir", &[("gitdir", "/somewhere/.git\n")], &[], &[]),
    ];
    for folder in &not_vouched {
        assert!(!vouched(&home, folder), "vouched for {}", folder.display());
        assert!(!vouched(&home, &folder.join("below")), "vouched below {}", folder.display());
    }
    assert!(vouched(&home, &shaped(&home, "only-a-head", &[("HEAD", BRANCH_HEAD)], &[], &[])), "a file named HEAD alone was not vouched for");
    assert!(vouched(&home, &home.repository("plain")), "a plain repository left the fast path");
}
