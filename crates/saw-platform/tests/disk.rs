//! Tests for what the disk answers about paths outside a scanned folder.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use saw_platform::files::{Disk, LocalDisk};
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::paths::expand_user;

#[test]
fn text_is_read_with_bad_bytes_replaced_and_every_line_ending_a_line_feed() {
    let isolated = Isolated::new("disk-text").unwrap();
    let file = isolated.file("script.sh", b"one\r\ntwo\rthree\n\xff\xed\xa0\x80end").unwrap();
    let disk = LocalDisk::new(isolated.root().to_path_buf());
    let path = file.to_string_lossy();
    assert_eq!(disk.read_regular_text(&path).unwrap(), "one\ntwo\nthree\n\u{fffd}\u{fffd}\u{fffd}\u{fffd}end");
    assert_eq!(disk.size(&path), Some(22));
    assert!(disk.is_regular_file(&path));
}

#[test]
fn a_pipe_or_a_folder_is_not_read() {
    let isolated = Isolated::new("disk-pipe").unwrap();
    let pipe = isolated.pipe("named").unwrap();
    let folder = isolated.folder("hooks").unwrap();
    let disk = LocalDisk::new(isolated.root().to_path_buf());
    assert_eq!(disk.read_regular_text(&pipe.to_string_lossy()), None);
    assert_eq!(disk.read_regular_text(&folder.to_string_lossy()), None);
    assert_eq!(disk.size(&isolated.root().join("absent").to_string_lossy()), None);
}

#[test]
fn a_folder_anyone_may_write_to_is_told_apart() {
    let isolated = Isolated::new("disk-writable").unwrap();
    let open = isolated.folder("open").unwrap();
    let closed = isolated.folder("closed").unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o755)).unwrap();
    let disk = LocalDisk::new(isolated.root().to_path_buf());
    assert!(disk.others_may_write(&open.to_string_lossy()));
    assert!(!disk.others_may_write(&closed.to_string_lossy()));
    assert!(!disk.others_may_write(&isolated.root().join("absent").to_string_lossy()));
}

#[test]
fn a_leading_tilde_expands_as_python_expands_it() {
    let home = Path::new("/opt/home/");
    assert_eq!(expand_user("~", home), Path::new("/opt/home"));
    assert_eq!(expand_user("~/", home).to_string_lossy(), "/opt/home/");
    assert_eq!(expand_user("~//etc/x", home).to_string_lossy(), "/opt/home//etc/x");
    assert_eq!(expand_user("~/bin/tool", home), Path::new("/opt/home/bin/tool"));
    assert_eq!(expand_user("x/~", home), Path::new("x/~"));
    assert_eq!(expand_user("~", Path::new("/")).to_string_lossy(), "/");
}
