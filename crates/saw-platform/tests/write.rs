//! Tests for safe writes.

#![cfg(unix)]

use std::fs;
use std::io;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::time::{Duration, SystemTime};

use saw_platform::files::answers_in_other_letters;
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::write::*;

fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

#[test]
fn a_file_is_written_in_one_step_and_reads_back() {
    let sandbox = Isolated::new("plain").unwrap();
    let root = sandbox.folder("work").unwrap();
    let file = root.join("made/on/the/way/state.json");
    replace(&file, b"{}", Mode::Set(0o600), AtALink::Refuse).unwrap();
    assert_eq!(fs::read(&file).unwrap(), b"{}");
    assert_eq!(mode_of(&file), 0o600);
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    replace(&file, b"[]", Mode::AsAPlainWrite, AtALink::Refuse).unwrap();
    assert_eq!(mode_of(&file), 0o640);
}

#[test]
fn a_link_at_the_name_is_refused_followed_or_replaced() {
    let sandbox = Isolated::new("at-name").unwrap();
    let root = sandbox.folder("work").unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(root.join("target.json"), b"old").unwrap();
    symlink(root.join("target.json"), root.join("link.json")).unwrap();
    assert!(matches!(replace(&root.join("link.json"), b"new", Mode::Set(0o600), AtALink::Refuse), Err(WriteError::Redirected(_))));
    replace(&root.join("link.json"), b"through", Mode::Set(0o600), AtALink::FollowTrusted).unwrap();
    assert_eq!(fs::read(root.join("target.json")).unwrap(), b"through");
    replace(&root.join("link.json"), b"replaced", Mode::Set(0o600), AtALink::Replace).unwrap();
    assert!(!fs::symlink_metadata(root.join("link.json")).unwrap().file_type().is_symlink());
    assert_eq!(fs::read(root.join("target.json")).unwrap(), b"through");
}

#[test]
fn a_link_others_could_have_placed_is_refused() {
    let sandbox = Isolated::new("others").unwrap();
    let root = sandbox.folder("work").unwrap();
    fs::create_dir_all(root.join("real")).unwrap();
    for (holder, writable_by_others, expect_refused) in [("private", 0o755, false), ("shared", 0o757, true)] {
        fs::create_dir_all(root.join(holder)).unwrap();
        symlink(root.join("real"), root.join(holder).join("way")).unwrap();
        fs::set_permissions(root.join(holder), fs::Permissions::from_mode(writable_by_others)).unwrap();
        let answer = replace(&root.join(holder).join("way/file.txt"), b"x", Mode::Set(0o600), AtALink::Refuse);
        assert_eq!(matches!(answer, Err(WriteError::Redirected(_))), expect_refused, "{holder}");
    }
}

fn names_in(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(folder).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    names
}

#[test]
fn a_staged_file_replaces_the_one_in_place_only_when_it_is_put_there() {
    let sandbox = Isolated::new("staged").unwrap();
    let root = sandbox.folder("work").unwrap();
    let file = root.join("records.jsonl");
    fs::write(&file, b"old").unwrap();
    let staged = |text: &'static [u8]| staged_with(&file, Mode::AsAPlainWrite, AtALink::FollowTrusted, |file| io::Write::write_all(file, text)).unwrap();
    drop(staged(b"never put in place"));
    assert_eq!((names_in(&root), fs::read(&file).unwrap()), (vec!["records.jsonl".to_string()], b"old".to_vec()));
    let new = staged(b"new");
    assert_eq!((names_in(&root).len(), fs::read(&file).unwrap()), (2, b"old".to_vec()));
    new.put_in_place().unwrap();
    assert_eq!((names_in(&root), fs::read(&file).unwrap()), (vec!["records.jsonl".to_string()], b"new".to_vec()));
}

#[test]
fn only_old_contents_never_put_in_place_are_cleared() {
    let sandbox = Isolated::new("abandoned").unwrap();
    let root = sandbox.folder("work").unwrap();
    let day = Duration::from_secs(24 * 60 * 60);
    let (abandoned, recent) = (".saw-0123456789abcdef.jsonl", ".saw-fedcba9876543210.jsonl");
    let in_capitals = Some(".saw-0123456789ABCDEF.jsonl").filter(|_| !answers_in_other_letters(&root));
    let own: Vec<&str> = in_capitals.into_iter().chain([".saw-0123456789abcdef.my notes.jsonl", ".saw-0123456789abcdef.txt", ".saw-notes.jsonl", "npm.jsonl"]).collect();
    for name in [abandoned, recent].into_iter().chain(own.iter().copied()) {
        fs::write(root.join(name), b"x").unwrap();
        if name != recent {
            fs::File::options().write(true).open(root.join(name)).unwrap().set_modified(SystemTime::now() - 2 * day).unwrap();
        }
    }
    let mut kept: Vec<&str> = own.into_iter().chain([recent]).collect();
    kept.sort_unstable();
    let folder_named_like_one = root.join(".saw-00000000000000aa.jsonl");
    remove_abandoned(&root, "jsonl", day);
    assert_eq!(names_in(&root), kept);
    fs::create_dir(&folder_named_like_one).unwrap();
    remove_abandoned(&root, "jsonl", Duration::ZERO);
    assert!(folder_named_like_one.is_dir() && !root.join(recent).exists());
}

#[test]
fn a_dropped_staged_file_leaves_a_folder_at_its_name() {
    let sandbox = Isolated::new("staged-folder").unwrap();
    let root = sandbox.folder("work").unwrap();
    let staged = staged_with(&root.join("records.jsonl"), Mode::AsAPlainWrite, AtALink::Refuse, |_| Ok(())).unwrap();
    let at = root.join(&names_in(&root)[0]);
    fs::remove_file(&at).unwrap();
    fs::create_dir(&at).unwrap();
    fs::write(at.join("mine.txt"), b"x").unwrap();
    drop(staged);
    assert!(at.join("mine.txt").exists());
}

#[test]
fn a_failed_write_leaves_nothing_behind() {
    let sandbox = Isolated::new("failed").unwrap();
    let root = sandbox.folder("work").unwrap();
    let answer = write_with(&root.join("never.json"), Mode::Set(0o600), AtALink::Refuse, |_| Err(io::Error::other("stopped")));
    assert!(answer.is_err());
    assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
}

#[test]
fn a_loop_of_links_is_refused() {
    let sandbox = Isolated::new("loop").unwrap();
    let root = sandbox.folder("work").unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    symlink(root.join("b"), root.join("a")).unwrap();
    symlink(root.join("a"), root.join("b")).unwrap();
    assert!(matches!(replace(&root.join("a/file.txt"), b"x", Mode::Set(0o600), AtALink::Refuse), Err(WriteError::Redirected(_))));
}

#[test]
fn a_new_file_is_written_once_and_never_replaces_an_entry() {
    let sandbox = Isolated::new("write-new").unwrap();
    let target = sandbox.folder("work").unwrap().join("record.json");
    write_new(&target, b"first", Mode::AsAPlainWrite, AtALink::Refuse).unwrap();
    let refused = write_new(&target, b"second", Mode::AsAPlainWrite, AtALink::Refuse);
    assert!(matches!(refused, Err(WriteError::Io(error)) if error.kind() == io::ErrorKind::AlreadyExists));
    assert_eq!(fs::read(&target).unwrap(), b"first");
    assert_eq!(fs::read_dir(target.parent().unwrap()).unwrap().count(), 1);
}
