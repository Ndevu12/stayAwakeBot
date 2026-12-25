//! Tests for reading a folder as main's scan reads a repository: what a reading records when it
//! cannot read, and what a narrowed reading shares with the whole.

mod support {
    pub mod folder_readings;
}

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use saw_detect::matchers::FilePath;
use saw_platform::sandbox::Isolated;
use support::folder_readings::folder;

#[test]
fn a_narrowed_reading_records_what_it_cannot_read_where_the_whole_folder_does() {
    let isolated = Isolated::new("narrowed").unwrap();
    let root = isolated.root().join("tree");
    fs::create_dir_all(root.join("node_modules")).unwrap();
    fs::write(root.join("a.js"), "a").unwrap();
    let whole = folder(&root, 1000);
    let narrowed = whole.narrowed_to(vec!["a.js".into(), "gone.js".into()]);
    assert_eq!(narrowed.files(), [FilePath::of_text("a.js"), FilePath::of_text("gone.js")]);
    assert_eq!(narrowed.unnarrowed().files(), [FilePath::of_text("a.js")]);
    narrowed.gaps().record_unread("gone.js: lost".into());
    assert_eq!(whole.gaps().read_errors(), ["gone.js: lost"]);
    assert_eq!(whole.gaps().left_out(), BTreeSet::from(["node_modules".to_string()]));
}

#[test]
fn a_size_limit_of_zero_or_less_reads_no_window_of_a_file_over_it() {
    let isolated = Isolated::new("no-limit").unwrap();
    fs::write(isolated.root().join("a.js"), "const a = 1;\n").unwrap();
    for limit in [0, -5] {
        let reading = folder(isolated.root(), limit);
        assert_eq!(reading.source_windows(&FilePath::of_text("a.js")), Vec::<(u64, String)>::new());
        assert_eq!(reading.read_bytes(&FilePath::of_text("a.js"), None), None);
        assert_eq!(reading.read_bytes(&FilePath::of_text("a.js"), Some(5)).as_deref(), Some(&b"const"[..]));
    }
}

#[test]
fn an_empty_root_is_the_current_folder() {
    assert_eq!(folder(&PathBuf::new(), 1000).root(), Path::new("."));
}

#[cfg(unix)]
#[test]
fn a_root_that_cannot_be_listed_is_recorded_as_the_folder_itself() {
    use std::os::unix::fs::PermissionsExt;
    let isolated = Isolated::new("locked-root").unwrap();
    let root = isolated.root().join("locked");
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o000)).unwrap();
    let listed = fs::read_dir(&root).is_ok();
    let reading = folder(&root, 1000);
    let files = reading.files();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    if listed {
        return;
    }
    assert!(files.is_empty());
    assert_eq!(reading.gaps().read_errors(), ["./: PermissionError"]);
}
