//! Tests for reading a repository's git directory in canonical form only: anything else is an
//! unknown, and the layouts git makes still read.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use saw_git::git_dir_pointers::{common_dir, common_dir_as_git_reads, gitfile_target, gitfile_target_as_git_reads, is_git_directory};
use saw_git::{Context, Folders, Git, Request, own};
use saw_platform::sandbox::Isolated;

fn pointer(isolated: &Isolated, bytes: &[u8]) -> PathBuf {
    isolated.file("repo/.git", bytes).unwrap()
}

fn under(base: &Path, name: &[u8]) -> PathBuf {
    base.join(OsStr::from_bytes(name))
}

fn running_as_root() -> bool {
    saw_platform::account::user_id() == 0
}

#[test]
fn a_canonical_gitfile_names_its_target_byte_for_byte() {
    let isolated = Isolated::new("pointer-gitfile").unwrap();
    let repo = isolated.root().join("repo");
    for (written, target) in [(&b"gitdir: wt \n"[..], &b"wt "[..]), (b"gitdir: g\xff\n", b"g\xff"), (b"gitdir:  wt", b" wt"), (b"gitdir: ../.git/modules/s\n", b"../.git/modules/s")] {
        assert_eq!(gitfile_target(&pointer(&isolated, written)), Some(under(&repo, target)), "{:?}", String::from_utf8_lossy(written));
    }
    assert_eq!(gitfile_target(&pointer(&isolated, b"gitdir: /abs/wt\n")), Some(PathBuf::from("/abs/wt")));
}

#[test]
fn a_gitfile_that_is_not_canonical_is_unknown() {
    let isolated = Isolated::new("pointer-malformed").unwrap();
    for written in [&b"gitdir:wt\n"[..], b"GITDIR: wt\n", b" gitdir: wt\n", b"gitdir: \n", b"gitdir: ", b"gitdir: wt\r\n", b"gitdir: wt\n\n", b"gitdir: wt\0rest\n", b"gitdir: wt\n\0"] {
        assert_eq!(gitfile_target(&pointer(&isolated, written)), None, "{:?}", String::from_utf8_lossy(written));
    }
}

#[test]
fn a_commondir_that_is_not_canonical_is_unknown() {
    let isolated = Isolated::new("pointer-commondir").unwrap();
    let git_dir = isolated.folder("wt").unwrap();
    assert_eq!(common_dir(&git_dir), Some(git_dir.clone()));
    fs::write(git_dir.join("commondir"), b"../c2 \n").unwrap();
    assert_eq!(common_dir(&git_dir), Some(git_dir.join("../c2 ")));
    for written in [&b"../c2\n\0"[..], b"../c2\r\n", b"\n", b"", b"../c2\n\n"] {
        fs::write(git_dir.join("commondir"), written).unwrap();
        assert_eq!(common_dir(&git_dir), None, "{:?}", String::from_utf8_lossy(written));
    }
}

#[test]
fn a_gitfile_read_as_git_reads_it_strips_line_ends_then_ends_at_a_nul() {
    let isolated = Isolated::new("pointer-as-git").unwrap();
    let repo = isolated.root().join("repo");
    let read = [
        (&b"gitdir: wt\n"[..], &b"wt"[..]),
        (b"gitdir: wt", b"wt"),
        (b"gitdir: wt\r\n", b"wt"),
        (b"gitdir: wt\n\n\r", b"wt"),
        (b"gitdir: wt\0rest\r\n", b"wt"),
        (b"gitdir: wt\r\0", b"wt\r"),
        (b"gitdir:  wt \n", b" wt "),
        (b"gitdir: g\xff\n", b"g\xff"),
        (b"gitdir: \0rest\n", b""),
    ];
    for (written, target) in read {
        assert_eq!(gitfile_target_as_git_reads(&pointer(&isolated, written)), Some(under(&repo, target)), "{:?}", String::from_utf8_lossy(written));
    }
    assert_eq!(gitfile_target_as_git_reads(&pointer(&isolated, b"gitdir: /abs/wt\r\n")), Some(PathBuf::from("/abs/wt")));
    for written in [&b"gitdir:wt\n"[..], b"GITDIR: wt\n", b" gitdir: wt\n", b"gitdir: \n", b"gitdir: \r\n", b"gitdir: ", b"\0gitdir: wt\n"] {
        assert_eq!(gitfile_target_as_git_reads(&pointer(&isolated, written)), None, "{:?}", String::from_utf8_lossy(written));
    }
}

#[test]
fn a_commondir_read_as_git_reads_it_strips_line_ends_then_ends_at_a_nul() {
    let isolated = Isolated::new("commondir-as-git").unwrap();
    let git_dir = isolated.folder("wt").unwrap();
    assert_eq!(common_dir_as_git_reads(&git_dir), Some(git_dir.clone()), "no commondir");
    let read = [(&b"../c\n"[..], &b"../c"[..]), (b"../c\r\n", b"../c"), (b"../c\n\n", b"../c"), (b"../c\0x\r\n", b"../c"), (b"../c\r\n\0", b"../c\r\n"), (b"../c \n", b"../c "), (b"\n", b""), (b"\0x", b"")];
    for (written, target) in read {
        fs::write(git_dir.join("commondir"), written).unwrap();
        assert_eq!(common_dir_as_git_reads(&git_dir), Some(under(&git_dir, target)), "{:?}", String::from_utf8_lossy(written));
    }
    fs::write(git_dir.join("commondir"), b"").unwrap();
    assert_eq!(common_dir_as_git_reads(&git_dir), None, "git dies on an empty commondir");
    fs::remove_file(git_dir.join("commondir")).unwrap();
    std::os::unix::fs::symlink("nowhere", git_dir.join("commondir")).unwrap();
    assert_eq!(common_dir_as_git_reads(&git_dir), None, "git dies on a commondir it finds but cannot read");
}

fn plain_git_dir(isolated: &Isolated, head: &[u8]) -> PathBuf {
    let git_dir = isolated.folder("g").unwrap();
    for folder in ["objects", "refs"] {
        fs::create_dir_all(git_dir.join(folder)).unwrap();
    }
    fs::write(git_dir.join("HEAD"), head).unwrap();
    git_dir
}

#[test]
fn only_a_canonical_head_makes_a_git_directory() {
    let sha1 = "a".repeat(40);
    let sha256 = "b".repeat(64);
    let long_branch = format!("ref: refs/heads/{}\n", "x".repeat(400));
    let canonical = [
        format!("{sha1}\n"),
        sha256.clone(),
        "ref: refs/heads/main\n".into(),
        "ref: refs/heads/.invalid\n".into(),
        "ref: refs/heads/fix-\u{e9}\n".into(),
        "ref: refs/heads/feat/\u{65e5}\u{672c}\u{8a9e}\n".into(),
        long_branch,
    ];
    for head in canonical {
        let isolated = Isolated::new("head-canonical").unwrap();
        assert!(is_git_directory(&plain_git_dir(&isolated, head.as_bytes())), "{head:?}");
    }
    let spaces = format!("ref: {}refs/heads/main\n", " ".repeat(300));
    let rejected = [
        format!(" {sha1}\n"),
        format!("{}\n", "A".repeat(40)),
        "ref:\x0brefs/heads/main\n".into(),
        "ref:\u{a0}refs/heads/main\n".into(),
        "ref:refs/heads/main\n".into(),
        "ref: refs/heads/main\n\n".into(),
        "ref: refs/heads/a b\n".into(),
        "ref: HEAD\n".into(),
        format!("ref: refs/heads/{}\n", "x".repeat(5000)),
        "ref: refs/heads/a\u{7f}b\n".into(),
        spaces,
        String::new(),
    ];
    for head in rejected {
        let isolated = Isolated::new("head-rejected").unwrap();
        assert!(!is_git_directory(&plain_git_dir(&isolated, head.as_bytes())), "{head:?}");
    }
    let isolated = Isolated::new("head-link").unwrap();
    let git_dir = plain_git_dir(&isolated, b"ref: refs/heads/main\n");
    fs::remove_file(git_dir.join("HEAD")).unwrap();
    std::os::unix::fs::symlink("refs/heads/main", git_dir.join("HEAD")).unwrap();
    assert!(!is_git_directory(&git_dir));
}

#[test]
fn objects_or_refs_this_user_cannot_search_is_not_a_git_directory() {
    if running_as_root() {
        eprintln!("skipped objects_or_refs_this_user_cannot_search_is_not_a_git_directory: root searches every folder");
        return;
    }
    for folder in ["objects", "refs"] {
        let isolated = Isolated::new("unsearchable").unwrap();
        let git_dir = plain_git_dir(&isolated, b"ref: refs/heads/main\n");
        fs::set_permissions(git_dir.join(folder), fs::Permissions::from_mode(0o600)).unwrap();
        let taken = is_git_directory(&git_dir);
        fs::set_permissions(git_dir.join(folder), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!taken, "{folder}");
    }
}

struct Maker {
    git: Git,
    env: BTreeMap<OsString, OsString>,
}

impl Maker {
    fn new(isolated: &Isolated) -> Maker {
        let mut env = isolated.sandbox().env().os_variables().clone();
        let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
        let git = Git::new(folders, env.clone());
        for (key, value) in [("GIT_AUTHOR_NAME", "t"), ("GIT_AUTHOR_EMAIL", "t@example.invalid"), ("GIT_COMMITTER_NAME", "t"), ("GIT_COMMITTER_EMAIL", "t@example.invalid")] {
            env.insert(key.into(), value.into());
        }
        Maker { git, env }
    }

    fn run(&self, repo: &Path, args: &[&str]) {
        own(repo);
        let mut request = Request::new(Context::SawOwned, Some(repo), args);
        request.env = Some(&self.env);
        self.git.output(&request).unwrap_or_else(|error| panic!("git {args:?}: {error}"));
    }

    fn repository(&self, repo: &Path, init: &[&str]) {
        fs::create_dir_all(repo).unwrap();
        self.run(repo, init);
        self.run(repo, &["commit", "-q", "--allow-empty", "-m", "one"]);
    }
}

#[test]
fn the_layouts_git_makes_read_as_git_directories() {
    let isolated = Isolated::new("layouts").unwrap();
    let maker = Maker::new(&isolated);
    let clone = isolated.root().join("clone");
    maker.repository(&clone, &["init", "-q"]);
    assert!(is_git_directory(&clone.join(".git")), "a plain repository");

    let linked = isolated.root().join("linked");
    maker.run(&clone, &["worktree", "add", "-q", "--detach", linked.to_str().unwrap()]);
    let linked_git_dir = gitfile_target(&linked.join(".git")).expect("a linked worktree's pointer");
    assert!(is_git_directory(&linked_git_dir), "a linked worktree");

    let sha256 = isolated.root().join("sha256");
    maker.repository(&sha256, &["init", "-q", "--object-format=sha256"]);
    maker.run(&sha256, &["checkout", "-q", "--detach"]);
    assert_eq!(fs::read(sha256.join(".git/HEAD")).unwrap().len(), 65);
    assert!(is_git_directory(&sha256.join(".git")), "a detached sha256 repository");

    for branch in ["fix-\u{e9}", "feat/\u{65e5}\u{672c}\u{8a9e}", &vec!["segment-".repeat(10); 4].join("/")] {
        let named = isolated.root().join("named").join(branch.len().to_string());
        maker.repository(&named, &["init", "-q", "-b", branch]);
        assert!(is_git_directory(&named.join(".git")), "a repository on {branch}");
    }

    let reftable = isolated.root().join("reftable");
    maker.repository(&reftable, &["init", "-q", "--ref-format=reftable"]);
    assert!(is_git_directory(&reftable.join(".git")), "a reftable repository");

    let module_git_dir = clone.join(".git/modules/s");
    fs::create_dir_all(&module_git_dir).unwrap();
    maker.run(&module_git_dir, &["init", "-q", "--bare"]);
    let module = clone.join("s");
    fs::create_dir_all(&module).unwrap();
    fs::write(module.join(".git"), "gitdir: ../.git/modules/s\n").unwrap();
    let module_target = gitfile_target(&module.join(".git")).expect("a submodule's pointer");
    assert!(is_git_directory(&module_target), "a submodule");
}

/// Paths each process sees as its own, the last two naming a regular file this test holds open.
fn per_process_targets(held: i32) -> Vec<String> {
    let mut targets: Vec<String> = ["/dev/stdin", "/dev/fd/0", "/proc/self/fd/0", "/dev/stdout", "/proc/self/fd/1", "/dev/stderr", "/dev/fd/9"].map(String::from).to_vec();
    targets.extend([format!("/dev/fd/{held}"), format!("/proc/self/fd/{held}")]);
    targets
}

#[test]
fn a_gitfile_reaching_a_per_process_path_names_no_git_directory() {
    let isolated = Isolated::new("pointer-gitfile-own").unwrap();
    isolated.folder("real.git").unwrap();
    let held_file = fs::File::open(isolated.file("held", b"gitdir: real.git\n").unwrap()).unwrap();
    let held = std::os::fd::AsRawFd::as_raw_fd(&held_file);
    let dot_git = isolated.root().join("repo/.git");
    fs::create_dir_all(dot_git.parent().unwrap()).unwrap();
    for target in per_process_targets(held) {
        let _ = fs::remove_file(&dot_git);
        std::os::unix::fs::symlink(&target, &dot_git).unwrap();
        assert_eq!(gitfile_target_as_git_reads(&dot_git), None, "a link to {target}");
    }
    for written in [&b"gitdir: /dev/fd/0\n"[..], b"gitdir: /proc/self/cwd\n", b"gitdir: /dev/stdout"] {
        assert_eq!(gitfile_target_as_git_reads(&pointer(&isolated, written)), None, "{:?}", String::from_utf8_lossy(written));
    }
}

#[test]
fn a_commondir_reaching_a_per_process_path_names_no_common_directory() {
    let isolated = Isolated::new("pointer-commondir-own").unwrap();
    let git_dir = isolated.folder("common/worktrees/w").unwrap();
    let held_file = fs::File::open(isolated.file("held", b"../..\n").unwrap()).unwrap();
    let held = std::os::fd::AsRawFd::as_raw_fd(&held_file);
    let commondir = git_dir.join("commondir");
    for target in per_process_targets(held) {
        let _ = fs::remove_file(&commondir);
        std::os::unix::fs::symlink(&target, &commondir).unwrap();
        assert_eq!(common_dir_as_git_reads(&git_dir), None, "a link to {target}");
    }
    for written in [&b"/proc/self/cwd\n"[..], b"/dev/fd/0"] {
        let _ = fs::remove_file(&commondir);
        fs::write(&commondir, written).unwrap();
        assert_eq!(common_dir_as_git_reads(&git_dir), None, "{:?}", String::from_utf8_lossy(written));
    }
}
