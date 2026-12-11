//! Tests for reading a folder as main's scan reads a repository: what a reading records when it
//! cannot read, what a narrowed reading shares with the whole, and how a name that is not text is
//! read.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use saw_engine::examiner::folder::Folder;
use saw_engine::policy::ScanOptions;
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;

fn sandbox(name: &str) -> Isolated {
    Isolated::new(name).unwrap()
}

fn options(max_file_bytes: i64) -> ScanOptions {
    ScanOptions {
        exclude_dirs: BTreeSet::from(["node_modules".to_string()]),
        keep_dirs: BTreeSet::new(),
        max_file_bytes,
        remote_clone_depth: 50,
        scan_build_outputs: false,
        deep: false,
        history: false,
        dependency_advisories: false,
        external_audit: false,
    }
}

fn folder(root: &Path, max_file_bytes: i64) -> Folder {
    Folder::new(root.to_path_buf(), "folder".into(), None, &options(max_file_bytes))
}

#[test]
fn a_narrowed_reading_records_what_it_cannot_read_where_the_whole_folder_does() {
    let isolated = sandbox("narrowed");
    let root = isolated.root().join("tree");
    fs::create_dir_all(root.join("node_modules")).unwrap();
    fs::write(root.join("a.js"), "a").unwrap();
    let whole = folder(&root, 1000);
    let narrowed = whole.narrowed_to(vec!["a.js".into(), "gone.js".into()]);
    assert_eq!(narrowed.files(), ["a.js", "gone.js"]);
    assert_eq!(narrowed.unnarrowed().files(), ["a.js"]);
    narrowed.gaps().record_unread("gone.js: lost".into());
    assert_eq!(whole.gaps().read_errors(), ["gone.js: lost"]);
    assert_eq!(whole.gaps().left_out(), BTreeSet::from(["node_modules".to_string()]));
}

#[test]
fn a_size_limit_of_zero_or_less_reads_no_window_of_a_file_over_it() {
    let isolated = sandbox("no-limit");
    fs::write(isolated.root().join("a.js"), "const a = 1;\n").unwrap();
    for limit in [0, -5] {
        let reading = folder(isolated.root(), limit);
        assert_eq!(reading.source_windows("a.js"), Vec::<(u64, String)>::new());
        assert_eq!(reading.read_bytes("a.js", None), None);
        assert_eq!(reading.read_bytes("a.js", Some(5)).as_deref(), Some(&b"const"[..]));
    }
}

#[test]
fn an_empty_root_is_the_current_folder() {
    assert_eq!(folder(&PathBuf::new(), 1000).root(), Path::new("."));
}

#[test]
fn a_narrowed_name_no_file_can_have_is_recorded_as_unread() {
    let isolated = sandbox("unnameable");
    let name = SurrogateText::from_code_points(vec![u32::from('a'), 0xD800, u32::from('.'), u32::from('j'), u32::from('s')]);
    let narrowed = folder(isolated.root(), 1000).narrowed_to(vec![name, "b.js".into()]);
    assert_eq!(narrowed.files(), ["a\u{fffd}.js", "b.js"]);
    assert_eq!(narrowed.gaps().read_errors(), ["a\u{fffd}.js: UnicodeEncodeError"]);
}

#[cfg(unix)]
#[test]
fn a_root_that_cannot_be_listed_is_recorded_as_the_folder_itself() {
    use std::os::unix::fs::PermissionsExt;
    let isolated = sandbox("locked-root");
    let root = isolated.root().join("locked");
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0)).unwrap();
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

#[cfg(target_os = "linux")]
#[test]
fn a_name_that_is_not_text_is_read_by_its_exact_path_unless_another_file_shares_its_text() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let isolated = sandbox("names");
    let root = isolated.root().join("tree");
    fs::create_dir(&root).unwrap();
    fs::write(root.join(OsStr::from_bytes(b"one\xff.js")), "first").unwrap();
    fs::write(root.join(OsStr::from_bytes(b"two\xfe.js")), "second").unwrap();
    fs::write(root.join(OsStr::from_bytes(b"two\xfd.js")), "third").unwrap();
    let reading = folder(&root, 1000);
    let mut files = reading.files();
    files.sort();
    assert_eq!(files, ["one\u{fffd}.js", "two\u{fffd}.js"]);
    assert_eq!(reading.read_text("one\u{fffd}.js").as_deref(), Some("first"));
    assert_eq!(reading.read_text("two\u{fffd}.js"), None);
    assert_eq!(reading.gaps().read_errors(), ["two\u{fffd}.js: more than one file has this name"]);
}

#[cfg(target_os = "linux")]
#[test]
fn a_narrowed_name_that_is_not_text_is_read_by_its_exact_path_before_any_walk() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use saw_utils::encodings::surrogate_escape::decoded;
    let isolated = sandbox("narrowed-names");
    fs::write(isolated.root().join(OsStr::from_bytes(b"one\xff.js")), "first").unwrap();
    let narrowed = folder(isolated.root(), 1000).narrowed_to(vec![decoded(b"one\xff.js")]);
    assert_eq!(narrowed.files(), ["one\u{fffd}.js"]);
    assert_eq!(narrowed.read_text("one\u{fffd}.js").as_deref(), Some("first"));
    assert_eq!(narrowed.read_bytes("one\u{fffd}.js", None).as_deref(), Some(&b"first"[..]));
    assert!(narrowed.gaps().read_errors().is_empty());
}
