//! Tests for how a folder's files are named and found: a name that is not text is read by its exact
//! path, a name built beside a listed one reads the file main reads, and a name that cannot be read
//! exactly is recorded as unread.

mod support {
    pub mod folder_readings;
}

use std::fs;

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_platform::sandbox::Isolated;
use support::folder_readings::folder;

#[test]
fn a_narrowed_name_no_file_can_have_is_recorded_as_unread() {
    let isolated = Isolated::new("unnameable").unwrap();
    let name = SurrogateText::from_code_points(vec![u32::from('a'), 0xD800, u32::from('.'), u32::from('j'), u32::from('s')]);
    let narrowed = folder(isolated.root(), 1000).narrowed_to(vec![name, "b.js".into()]);
    assert_eq!(narrowed.files(), ["a\u{fffd}.js", "b.js"]);
    assert_eq!(narrowed.gaps().read_errors(), ["a\u{fffd}.js: UnicodeEncodeError"]);
}

#[cfg(target_os = "linux")]
#[test]
fn a_name_that_is_not_text_is_read_by_its_exact_path_unless_another_file_shares_its_text() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let isolated = Isolated::new("names").unwrap();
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
    let isolated = Isolated::new("narrowed-names").unwrap();
    fs::write(isolated.root().join(OsStr::from_bytes(b"one\xff.js")), "first").unwrap();
    let narrowed = folder(isolated.root(), 1000).narrowed_to(vec![decoded(b"one\xff.js")]);
    assert_eq!(narrowed.files(), ["one\u{fffd}.js"]);
    assert_eq!(narrowed.read_text("one\u{fffd}.js").as_deref(), Some("first"));
    assert_eq!(narrowed.read_bytes("one\u{fffd}.js", None).as_deref(), Some(&b"first"[..]));
    assert!(narrowed.gaps().read_errors().is_empty());
}

#[test]
fn a_name_built_beside_a_listed_name_written_with_a_replacement_character_reads_the_file_beside_it() {
    let isolated = Isolated::new("built-beside").unwrap();
    let vscode = isolated.root().join("p\u{fffd}").join(".vscode");
    fs::create_dir_all(&vscode).unwrap();
    fs::write(vscode.join("settings.json"), "{}").unwrap();
    fs::write(vscode.join("tasks.json"), "beside").unwrap();
    let narrowed = folder(isolated.root(), 1000).narrowed_to(vec!["p\u{fffd}/.vscode/settings.json".into()]);
    assert_eq!(narrowed.read_text("p\u{fffd}/.vscode/tasks.json").as_deref(), Some("beside"));
    assert!(narrowed.gaps().read_errors().is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn a_name_built_beside_a_listed_name_that_is_not_text_reads_the_file_beside_it_and_never_a_look_alike() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use saw_utils::encodings::surrogate_escape::decoded;
    let isolated = Isolated::new("built-beside-exact").unwrap();
    let exact = isolated.root().join(OsStr::from_bytes(b"p\xff")).join(".vscode");
    let look_alike = isolated.root().join("p\u{fffd}").join(".vscode");
    for (place, text) in [(&exact, "beside"), (&look_alike, "look-alike")] {
        fs::create_dir_all(place).unwrap();
        fs::write(place.join("tasks.json"), text).unwrap();
    }
    fs::write(exact.join("settings.json"), "{}").unwrap();
    let narrowed = folder(isolated.root(), 1000).narrowed_to(vec![decoded(b"p\xff/.vscode/settings.json")]);
    assert_eq!(narrowed.read_text("p\u{fffd}/.vscode/tasks.json").as_deref(), Some("beside"));
    assert!(narrowed.gaps().read_errors().is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn a_name_under_a_folder_written_alike_for_two_folders_is_recorded_as_unread() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let isolated = Isolated::new("written-alike-folders").unwrap();
    for (folder_name, file) in [(&b"p\xff"[..], "a.js"), (&b"p\xfe"[..], "b.js")] {
        let place = isolated.root().join(OsStr::from_bytes(folder_name));
        fs::create_dir_all(&place).unwrap();
        fs::write(place.join(file), "x").unwrap();
    }
    let whole = folder(isolated.root(), 1000);
    assert_eq!(whole.read_text("p\u{fffd}/a.js"), None);
    assert_eq!(whole.read_text("p\u{fffd}/c.js"), None);
    let mut recorded = whole.gaps().read_errors();
    recorded.sort();
    assert_eq!(
        recorded,
        [
            "p\u{fffd}/a.js: more than one folder is named like its folder",
            "p\u{fffd}/b.js: more than one folder is named like its folder",
            "p\u{fffd}/c.js: more than one folder is named like its folder",
        ]
    );
}

#[cfg(unix)]
#[test]
fn a_name_under_folders_written_alike_is_recorded_as_unread_and_never_read_from_either_folder() {
    use saw_utils::encodings::surrogate_escape::decoded;
    let isolated = Isolated::new("narrowed-folders-alike").unwrap();
    let narrowed = folder(isolated.root(), 1000).narrowed_to(vec![decoded(b"p\xff/.vscode/settings.json"), decoded(b"p\xfe/.vscode/tasks.json")]);
    assert_eq!(narrowed.read_text("p\u{fffd}/.vscode/tasks.json"), None);
    assert_eq!(narrowed.read_bytes("p\u{fffd}/.vscode/launch.json", None), None);
    assert_eq!(
        narrowed.gaps().read_errors(),
        [
            "p\u{fffd}/.vscode/settings.json: more than one folder is named like its folder",
            "p\u{fffd}/.vscode/tasks.json: more than one folder is named like its folder",
            "p\u{fffd}/.vscode/launch.json: more than one folder is named like its folder",
        ]
    );
}
