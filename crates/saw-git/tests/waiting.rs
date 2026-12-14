//! Tests for telling whether git would wait on a repository's configuration or on its git
//! directory's `HEAD` or `commondir`, reaching the git directory through `.git` and `commondir`
//! pointer files read exactly the way git 2.56.1 reads them.

#![cfg(unix)]

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use saw_git::waiting::{config_waits, is_git_directory};
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

fn git_of(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

/// Make a git directory at `relative` whose configuration is a pipe git would wait on.
fn waiting_git_dir(isolated: &Isolated, relative: &str) -> PathBuf {
    let git_dir = isolated.folder(relative).unwrap();
    for folder in ["objects", "refs"] {
        fs::create_dir_all(git_dir.join(folder)).unwrap();
    }
    fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    isolated.pipe(&format!("{relative}/config")).unwrap();
    git_dir
}

/// Make a working tree whose `.git` file holds `pointer`, and tell whether the probe says git waits.
fn waits_through(isolated: &Isolated, pointer: &[u8]) -> bool {
    let tree = isolated.folder("tree").unwrap();
    fs::write(tree.join(".git"), pointer).unwrap();
    config_waits(&git_of(isolated), &tree)
}

#[test]
fn a_canonical_pointer_reaches_the_git_directory_by_a_relative_or_absolute_target() {
    let isolated = Isolated::new("waits-canonical").unwrap();
    let git_dir = waiting_git_dir(&isolated, "store/g");
    let absolute = [b"gitdir: ", git_dir.as_os_str().as_bytes(), b"\n"].concat();
    assert!(waits_through(&isolated, &absolute), "absolute");
    assert!(waits_through(&isolated, b"gitdir: ../store/g\n"), "relative");
    assert!(waits_through(&isolated, b"gitdir: ../store/g"), "relative, no final line feed");
}

#[test]
fn a_target_that_is_not_utf8_is_followed_byte_for_byte() {
    let isolated = Isolated::new("waits-bytes").unwrap();
    let made = waiting_git_dir(&isolated, "store/g");
    let named = isolated.root().join("store").join(OsStr::from_bytes(b"g\xff"));
    fs::rename(&made, &named).unwrap();
    assert!(waits_through(&isolated, b"gitdir: ../store/g\xff\n"));
    assert!(!waits_through(&isolated, "gitdir: ../store/g\u{fffd}\n".as_bytes()), "the replacement character names another folder");
}

#[test]
fn a_pointer_to_no_git_directory_is_not_said_to_wait() {
    let isolated = Isolated::new("waits-missing").unwrap();
    waiting_git_dir(&isolated, "store/g");
    let missing = isolated.root().join("store/nowhere");
    assert!(!waits_through(&isolated, b"gitdir: ../store/nowhere\n"), "relative");
    assert!(!waits_through(&isolated, &[b"gitdir: ", missing.as_os_str().as_bytes(), b"\n"].concat()), "absolute");
}

#[test]
fn a_pointer_git_rejects_is_not_said_to_wait() {
    let isolated = Isolated::new("waits-rejected").unwrap();
    waiting_git_dir(&isolated, "store/g");
    for pointer in [&b"gitdir:../store/g\n"[..], b"gitdir:  ../store/g\n", b"gitdir: ../store/g \n", b" gitdir: ../store/g\n", b"GITDIR: ../store/g\n", b"gitdir: \n"] {
        assert!(!waits_through(&isolated, pointer), "{:?}", String::from_utf8_lossy(pointer));
    }
}

#[test]
fn a_pointer_git_reads_past_its_line_ends_or_a_nul_is_said_to_wait() {
    let isolated = Isolated::new("waits-line-ends").unwrap();
    waiting_git_dir(&isolated, "store/g");
    for pointer in [&b"gitdir: ../store/g\r\n"[..], b"gitdir: ../store/g\r", b"gitdir: ../store/g\n\n", b"gitdir: ../store/g\n\r\n", b"gitdir: ../store/g\0junk\n", b"gitdir: ../store/g\0junk\r\n"] {
        assert!(waits_through(&isolated, pointer), "{:?}", String::from_utf8_lossy(pointer));
    }
    for pointer in [&b"gitdir: ../store/g\r\0"[..], b"gitdir: ../store/g\n\0"] {
        assert!(!waits_through(&isolated, pointer), "a line end before a final NUL stays in the path: {:?}", String::from_utf8_lossy(pointer));
    }
}

#[test]
fn a_nul_right_after_the_prefix_names_the_folder_holding_the_pointer() {
    let isolated = Isolated::new("waits-nul-first").unwrap();
    let tree = waiting_git_dir(&isolated, "tree");
    fs::write(tree.join(".git"), b"gitdir: \0junk\n").unwrap();
    assert!(config_waits(&git_of(&isolated), &tree));
}

fn linked_git_dir(isolated: &Isolated, commondir: &[u8]) -> PathBuf {
    let common = waiting_git_dir(isolated, "common");
    let linked = common.join("worktrees/w");
    fs::create_dir_all(&linked).unwrap();
    fs::write(linked.join("HEAD"), b"ref: refs/heads/w\n").unwrap();
    fs::write(linked.join("commondir"), commondir).unwrap();
    linked
}

fn waits_in_linked(commondir: &[u8]) -> bool {
    let isolated = Isolated::new("waits-commondir").unwrap();
    linked_git_dir(&isolated, commondir);
    waits_through(&isolated, b"gitdir: ../common/worktrees/w\n")
}

#[test]
fn the_common_directory_is_read_from_commondir_as_git_reads_it() {
    for commondir in [&b"../..\n"[..], b"../..", b"../..\r\n", b"../..\n\n", b"../..\0x\n", b"../..\0x\r\n"] {
        assert!(waits_in_linked(commondir), "{:?}", String::from_utf8_lossy(commondir));
    }
    for commondir in [&b"../.. \n"[..], b"../..\r\n\0", b"\n", b"\0x\n", b""] {
        assert!(!waits_in_linked(commondir), "{:?}", String::from_utf8_lossy(commondir));
    }
}

#[test]
fn a_commondir_that_is_a_broken_link_is_not_said_to_wait() {
    let isolated = Isolated::new("waits-commondir-link").unwrap();
    let linked = linked_git_dir(&isolated, b"../..\n");
    fs::remove_file(linked.join("commondir")).unwrap();
    std::os::unix::fs::symlink("nowhere", linked.join("commondir")).unwrap();
    assert!(!waits_through(&isolated, b"gitdir: ../common/worktrees/w\n"));
}

/// Make a git directory at `relative` with a regular, empty configuration.
fn quiet_git_dir(isolated: &Isolated, relative: &str) -> PathBuf {
    let git_dir = isolated.folder(relative).unwrap();
    for folder in ["objects", "refs"] {
        fs::create_dir_all(git_dir.join(folder)).unwrap();
    }
    fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(git_dir.join("config"), b"").unwrap();
    git_dir
}

fn quiet_linked_git_dir(isolated: &Isolated) -> PathBuf {
    let linked = quiet_git_dir(isolated, "common").join("worktrees/w");
    fs::create_dir_all(&linked).unwrap();
    fs::write(linked.join("HEAD"), b"ref: refs/heads/w\n").unwrap();
    fs::write(linked.join("commondir"), b"../..\n").unwrap();
    linked
}

#[test]
fn a_pipe_at_head_is_said_to_wait_wherever_git_reads_the_git_directory() {
    let isolated = Isolated::new("waits-head-pipe").unwrap();
    let plain = quiet_git_dir(&isolated, "plain/.git");
    let bare = quiet_git_dir(&isolated, "bare.git");
    let linked = quiet_linked_git_dir(&isolated);
    let tree = isolated.folder("tree").unwrap();
    fs::write(tree.join(".git"), b"gitdir: ../common/worktrees/w\n").unwrap();
    let git = git_of(&isolated);
    for (git_dir, start) in [(&plain, plain.parent().unwrap()), (&bare, bare.as_path()), (&linked, tree.as_path())] {
        assert!(!config_waits(&git, start), "a regular HEAD: {}", start.display());
        fs::remove_file(git_dir.join("HEAD")).unwrap();
        isolated.pipe(git_dir.strip_prefix(isolated.root()).unwrap().join("HEAD").to_str().unwrap()).unwrap();
        assert!(config_waits(&git, start), "a pipe at HEAD: {}", start.display());
        assert!(!is_git_directory(git_dir), "{}", git_dir.display());
    }
}

#[test]
fn a_head_that_links_to_a_pipe_is_not_said_to_wait() {
    let isolated = Isolated::new("waits-head-link").unwrap();
    let bare = quiet_git_dir(&isolated, "bare.git");
    let git = git_of(&isolated);
    fs::remove_file(bare.join("HEAD")).unwrap();
    let pipe = isolated.pipe("elsewhere").unwrap();
    std::os::unix::fs::symlink(&pipe, bare.join("HEAD")).unwrap();
    assert!(!config_waits(&git, &bare), "git reads the link, never opens it");
}

#[test]
fn a_pipe_at_commondir_is_said_to_wait_when_git_reaches_it() {
    let isolated = Isolated::new("waits-commondir-pipe").unwrap();
    let linked = quiet_linked_git_dir(&isolated);
    let tree = isolated.folder("tree").unwrap();
    fs::write(tree.join(".git"), b"gitdir: ../common/worktrees/w\n").unwrap();
    let git = git_of(&isolated);
    assert!(!config_waits(&git, &tree), "a regular commondir");
    fs::remove_file(linked.join("commondir")).unwrap();
    isolated.pipe("common/worktrees/w/commondir").unwrap();
    assert!(config_waits(&git, &tree), "a pipe at commondir");
    assert!(!is_git_directory(&linked));
    fs::remove_file(linked.join("commondir")).unwrap();
    std::os::unix::fs::symlink(isolated.pipe("elsewhere").unwrap(), linked.join("commondir")).unwrap();
    assert!(config_waits(&git, &tree), "a link to a pipe at commondir");
    fs::write(linked.join("HEAD"), b"not a head\n").unwrap();
    assert!(!config_waits(&git, &tree), "git stops at a HEAD it rejects, before commondir");
}

/// Make a bare git directory whose configuration includes `target`, and tell whether the probe
/// says git waits.
fn waits_including(isolated: &Isolated, name: &str, target: &str) -> bool {
    let git_dir = quiet_git_dir(isolated, &format!("{name}.git"));
    fs::write(git_dir.join("config"), format!("[include]\n\tpath = {target}\n")).unwrap();
    config_waits(&git_of(isolated), &git_dir)
}

/// Make a bare git directory whose configuration includes a link to `target`, and tell whether the
/// probe says git waits.
fn waits_including_a_link_to(isolated: &Isolated, name: &str, target: &str) -> bool {
    let git_dir = quiet_git_dir(isolated, &format!("{name}.git"));
    std::os::unix::fs::symlink(target, git_dir.join("linked")).unwrap();
    fs::write(git_dir.join("config"), b"[include]\n\tpath = linked\n").unwrap();
    config_waits(&git_of(isolated), &git_dir)
}

#[test]
fn an_include_of_gits_own_standard_output_is_said_to_wait_on_linux() {
    let isolated = Isolated::new("waits-own-output").unwrap();
    for (index, target) in ["/dev/stdout", "/dev/fd/1", "/proc/self/fd/1", "/proc/thread-self/fd/1", "/dev/./stdout"].into_iter().enumerate() {
        assert_eq!(waits_including(&isolated, &format!("named{index}"), target), cfg!(target_os = "linux"), "{target}");
        assert_eq!(waits_including_a_link_to(&isolated, &format!("linked{index}"), target), cfg!(target_os = "linux"), "a link to {target}");
    }
}

#[test]
fn an_include_of_gits_input_error_output_or_a_descriptor_it_lacks_is_not_said_to_wait() {
    let isolated = Isolated::new("waits-own-descriptors").unwrap();
    let (held_reader, held_writer) = std::io::pipe().unwrap();
    let held = std::os::fd::AsRawFd::as_raw_fd(&held_reader);
    let mut targets: Vec<String> = ["/dev/stdin", "/dev/fd/0", "/proc/self/fd/0", "/dev/stderr", "/dev/fd/2", "/proc/self/fd/2", "/dev/fd/01", "/dev/fd/1/", "/dev/stdout/", "/proc/self/fd/1/.."].map(String::from).to_vec();
    targets.extend([format!("/dev/fd/{held}"), format!("/proc/self/fd/{held}"), format!("/proc/thread-self/fd/{held}")]);
    for (index, target) in targets.iter().enumerate() {
        assert!(!waits_including(&isolated, &format!("named{index}"), target), "{target}");
        assert!(!waits_including_a_link_to(&isolated, &format!("linked{index}"), target), "a link to {target}");
    }
    drop((held_reader, held_writer));
}

#[test]
fn a_commondir_reaching_gits_own_descriptors_is_judged_as_git_meets_them() {
    let isolated = Isolated::new("waits-commondir-own").unwrap();
    let (held_reader, held_writer) = std::io::pipe().unwrap();
    let held = std::os::fd::AsRawFd::as_raw_fd(&held_reader);
    let linked = quiet_linked_git_dir(&isolated);
    let tree = isolated.folder("tree").unwrap();
    fs::write(tree.join(".git"), b"gitdir: ../common/worktrees/w\n").unwrap();
    let git = git_of(&isolated);
    let rows = [("/dev/stdout".to_string(), cfg!(target_os = "linux")), ("/dev/stdin".into(), false), ("/dev/stderr".into(), false), (format!("/proc/self/fd/{held}"), false)];
    for (target, waits) in rows {
        fs::remove_file(linked.join("commondir")).unwrap();
        std::os::unix::fs::symlink(&target, linked.join("commondir")).unwrap();
        assert_eq!(config_waits(&git, &tree), waits, "commondir links to {target}");
    }
    drop((held_reader, held_writer));
}

/// Make a bare git directory whose `HEAD` holds `head` and whose configuration is a pipe, and tell
/// whether the probe says git waits.
fn waits_with_head(isolated: &Isolated, name: &str, head: &[u8]) -> bool {
    let git_dir = waiting_git_dir(isolated, &format!("{name}.git"));
    fs::write(git_dir.join("HEAD"), head).unwrap();
    config_waits(&git_of(isolated), &git_dir)
}

/// Make a bare git directory whose `HEAD` holds `head`, and tell whether it is a git directory.
fn is_git_directory_with_head(isolated: &Isolated, name: &str, head: &[u8]) -> bool {
    let git_dir = quiet_git_dir(isolated, &format!("{name}.git"));
    fs::write(git_dir.join("HEAD"), head).unwrap();
    is_git_directory(&git_dir)
}

#[test]
fn the_probe_accepts_head_exactly_as_git_accepts_it() {
    let isolated = Isolated::new("waits-head-forms").unwrap();
    let id = b"0123456789abcdef0123456789abcdef01234567";
    let with = |before: &[u8], after: &[u8]| [before, &id[..], after].concat();
    let accepted: Vec<Vec<u8>> = vec![
        b"ref: refs/heads/main\n".to_vec(),
        b"ref:refs/heads/main".to_vec(),
        b"ref:\t\n\r refs/x".to_vec(),
        [&b"ref:"[..], &[b' '; 246], b"refs/"].concat(),
        with(b"", b"\n"),
        id.to_ascii_uppercase(),
        with(b"", b"junk"),
        with(b"", b"\0junk"),
        with(b"", &id[..24]),
    ];
    let rejected: Vec<Vec<u8>> = vec![
        b"ref:\x0brefs/x".to_vec(),
        b"ref:\x0crefs/x".to_vec(),
        b"ref: heads/main".to_vec(),
        b"ref refs/heads/main".to_vec(),
        b"REF: refs/x".to_vec(),
        [&b"ref:"[..], &[b' '; 247], b"refs/"].concat(),
        with(b"  ", b""),
        with(b"\t", b""),
        id[..39].to_vec(),
        [&id[..39], &b"g"[..]].concat(),
        Vec::new(),
    ];
    for (index, head) in accepted.iter().enumerate() {
        assert!(waits_with_head(&isolated, &format!("accepted{index}"), head), "{:?}", String::from_utf8_lossy(head));
    }
    for (index, head) in rejected.iter().enumerate() {
        assert!(!waits_with_head(&isolated, &format!("rejected{index}"), head), "{:?}", String::from_utf8_lossy(head));
    }
}

#[test]
fn a_git_directory_for_the_scan_and_planner_is_read_as_on_main() {
    let isolated = Isolated::new("git-directory-as-main").unwrap();
    let id = "0123456789abcdef0123456789abcdef01234567";
    let accepted = [format!("{id}\n"), format!("  {id}\n"), format!("{id} extra"), format!("{id}{}", &id[..24]), "ref: refs/heads/main\n".into(), "ref:\x0brefs/x".into()];
    let rejected = [id.to_ascii_uppercase(), format!("{id}X\n"), format!("{id}\0junk"), id[..39].to_string(), "ref: heads/main".into(), String::new()];
    for (index, head) in accepted.iter().enumerate() {
        assert!(is_git_directory_with_head(&isolated, &format!("accepted{index}"), head.as_bytes()), "{head:?}");
    }
    for (index, head) in rejected.iter().enumerate() {
        assert!(!is_git_directory_with_head(&isolated, &format!("rejected{index}"), head.as_bytes()), "{head:?}");
    }
    let common = quiet_git_dir(&isolated, "common.git");
    let linked = common.join("worktrees/w");
    fs::create_dir_all(&linked).unwrap();
    fs::write(linked.join("HEAD"), b"ref: refs/heads/w\n").unwrap();
    for (commondir, found) in [(&b"../..\n"[..], true), (b"../.. \n", true), (b"\t../..\r\n", true), (b"../..\0junk\n", false), (b"../..\r\n\0", false), (b"", false)] {
        fs::write(linked.join("commondir"), commondir).unwrap();
        assert_eq!(is_git_directory(&linked), found, "{:?}", String::from_utf8_lossy(commondir));
    }
}

#[test]
fn a_head_git_rejects_keeps_a_pipe_at_commondir_from_being_said_to_wait() {
    let isolated = Isolated::new("waits-head-before-commondir").unwrap();
    let linked = quiet_linked_git_dir(&isolated);
    let tree = isolated.folder("tree").unwrap();
    fs::write(tree.join(".git"), b"gitdir: ../common/worktrees/w\n").unwrap();
    fs::remove_file(linked.join("commondir")).unwrap();
    isolated.pipe("common/worktrees/w/commondir").unwrap();
    let git = git_of(&isolated);
    for head in [&b"  0123456789abcdef0123456789abcdef01234567\n"[..], b"\t0123456789abcdef0123456789abcdef01234567", b"ref:\x0brefs/heads/w"] {
        fs::write(linked.join("HEAD"), head).unwrap();
        assert!(!config_waits(&git, &tree), "{:?}", String::from_utf8_lossy(head));
    }
    fs::write(linked.join("HEAD"), b"0123456789ABCDEF0123456789abcdef01234567junk").unwrap();
    assert!(config_waits(&git, &tree), "a detached HEAD git accepts");
}

#[test]
fn a_dot_git_reaching_a_per_process_path_is_not_said_to_wait() {
    let isolated = Isolated::new("waits-dot-git-own").unwrap();
    waiting_git_dir(&isolated, "real.git");
    let held_file = fs::File::open(isolated.file("held", b"gitdir: ../real.git\n").unwrap()).unwrap();
    let held = std::os::fd::AsRawFd::as_raw_fd(&held_file);
    let tree = isolated.folder("tree").unwrap();
    let git = git_of(&isolated);
    fs::write(tree.join(".git"), b"gitdir: ../real.git\n").unwrap();
    assert!(config_waits(&git, &tree), "a regular .git file pointing at a waiting git directory");
    for target in ["/dev/stdin".to_string(), "/dev/stdout".into(), "/dev/stderr".into(), format!("/proc/self/fd/{held}")] {
        fs::remove_file(tree.join(".git")).unwrap();
        std::os::unix::fs::symlink(&target, tree.join(".git")).unwrap();
        assert!(!config_waits(&git, &tree), "a .git link to {target}");
    }
}
