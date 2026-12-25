//! The record `saw govern prepare` leaves writes names and folders that are not UTF-8 with lone
//! surrogates, `saw govern apply` reads them back to their bytes, and names differing in one such
//! byte stay apart.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use saw_domains::govern::apply::written_state::{arrived_of, written_of};
use saw_domains::govern::prepare::arrived_state::{Checked, write_arrived_state};
use saw_domains::govern::prepare::state::{Judged, write_replayed_state};
use saw_git::governed::in_progress::Arrived;
use saw_git::governed::{FileChange, Holding, IndexChange, Location, RefChange, Replayed};
use saw_platform::sandbox::Isolated;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_escape::encoded;
use saw_utils::json::reading::loads;

const MODE: &str = "100644";
const BLOB: &str = "0123456789abcdef0123456789abcdef01234567";
const E_ACUTE: &[u8] = b"caf\xe9.txt";
const E_GRAVE: &[u8] = b"caf\xe8.txt";

fn place(parent: &Path, bytes: &[u8]) -> PathBuf {
    parent.join(OsStr::from_bytes(bytes))
}

fn location(top: &Path) -> Location {
    let git_dir = top.join(".git");
    Location {
        folder: top.to_path_buf(), git_dir: git_dir.clone(), common_dir: git_dir.clone(), work_tree: Some(top.to_path_buf()),
        index_file: git_dir.join("index"), objects: git_dir.join("objects"), alternates: Vec::new(), prefix: PathBuf::new(),
        object_format: "sha1".into(), folder_repository: Some(top.to_path_buf()), writable: true,
    }
}

/// Build a replay that writes and stages each name, on a branch named by the first.
fn replayed(into: &Path, top: &Path, names: &[&[u8]]) -> Replayed {
    let holding = Holding {
        into: into.to_path_buf(), bare: place(into, b"bare-\xff"), work: into.join("work"), files_index: into.join("files.index"),
        files_before: BLOB.into(), refs: BTreeMap::new(), head: "ref: refs/heads/main".into(), index: BTreeMap::new(), state: Vec::new(),
        base: BLOB.into(), location: location(top), symbolic_refs: BTreeMap::new(),
    };
    let entry = (MODE.as_bytes().to_vec(), BLOB.as_bytes().to_vec(), b"0".to_vec());
    Replayed {
        holding, finished: true, said: String::new(),
        files: names.iter().map(|name| FileChange { path: name.to_vec(), mode: MODE.into(), blob: BLOB.into() }).collect(),
        files_after: BLOB.into(),
        index: names.iter().map(|name| IndexChange { path: name.to_vec(), before: Vec::new(), after: vec![entry.clone()] }).collect(),
        refs: vec![RefChange { name: [b"refs/heads/".as_slice(), names[0]].concat(), new: BLOB.into(), old: String::new() }],
        upstreams: Vec::new(),
        head: "ref: refs/heads/main".into(), state_left: Vec::new(), state_removed: Vec::new(), stash_log: None,
        pseudo_refs: Vec::new(), output: (String::new(), String::new()), fetch_head: None, exit_code: None,
    }
}

fn judged(names: &[&[u8]]) -> Judged {
    Judged {
        releasable: true, verdict: "clean".into(), asks: false, clean_mark: None, applied_mark: None,
        written: names.iter().map(|name| (name.to_vec(), BLOB.into())).collect(),
        let_in: names.iter().map(|name| (name.to_vec(), MODE.into(), BLOB.into())).collect(),
        policy: None, moved_to: String::new(),
    }
}

/// Write the record of a replay of the names, its folders not UTF-8, and give its text.
fn recorded(isolated: &Isolated, names: &[&[u8]]) -> (String, PathBuf) {
    let into = isolated.folder("hold").unwrap();
    let top = place(isolated.root(), b"repo-\xe9");
    write_replayed_state(&into, &replayed(&into, &top, names), "state", &judged(names)).unwrap();
    (std::fs::read_to_string(into.join("state.json")).unwrap(), top)
}

fn bytes_of(value: &Value) -> Vec<u8> {
    encoded(&value.to_surrogate_text().unwrap()).unwrap()
}

fn listed(value: Option<Value>) -> Vec<Value> {
    value.unwrap().as_list().unwrap().iter().collect()
}

/// Read the name that opens an entry of a list of entries.
fn first_name(entry: &Value) -> Vec<u8> {
    bytes_of(&entry.as_list().unwrap().iter().next().unwrap())
}

fn keys(value: Option<Value>) -> Vec<Vec<u8>> {
    value.unwrap().as_map().unwrap().iter().map(|(key, _)| bytes_of(&key)).collect()
}

#[test]
fn a_name_and_folder_not_utf8_are_written_with_surrogates_and_read_back_as_their_bytes() {
    let isolated = Isolated::new("govern-state-not-utf8").unwrap();
    let (text, top) = recorded(&isolated, &[E_ACUTE]);
    assert!(text.contains(r#""caf\udce9.txt""#), "{text}");
    assert!(text.contains(r#""refs/heads/caf\udce9.txt""#), "{text}");
    assert!(!text.contains('\u{fffd}') && !text.contains(r"�"), "{text}");
    let state = loads(&text).unwrap();
    assert_eq!(bytes_of(&state.get("top").unwrap()), top.as_os_str().as_bytes());
    assert!(bytes_of(&state.get("holding").unwrap()).ends_with(b"bare-\xff"));
    assert_eq!(bytes_of(&listed(state.get("paths"))[0]), E_ACUTE);
    for list in ["files", "index", "let_in"] {
        assert_eq!(first_name(&listed(state.get(list))[0]), E_ACUTE, "{list}");
    }
    for map in ["before", "written"] {
        assert_eq!(keys(state.get(map)), [E_ACUTE], "{map}");
    }
}

#[test]
fn two_names_differing_only_in_a_byte_not_utf8_stay_two_names() {
    let isolated = Isolated::new("govern-state-two-names").unwrap();
    let (text, _) = recorded(&isolated, &[E_ACUTE, E_GRAVE]);
    let state = loads(&text).unwrap();
    for map in ["before", "written"] {
        assert_eq!(keys(state.get(map)), [E_ACUTE, E_GRAVE], "{map}");
    }
    for list in ["paths", "files", "index", "let_in"] {
        let names: Vec<Vec<u8>> = listed(state.get(list)).iter().map(|entry| if list == "paths" { bytes_of(entry) } else { first_name(entry) }).collect();
        assert_eq!(names, [E_ACUTE, E_GRAVE], "{list}");
    }
}

#[test]
fn apply_reads_two_names_differing_in_a_byte_not_utf8_back_as_two_exact_names() {
    let isolated = Isolated::new("govern-apply-reads-two-names").unwrap();
    let (text, top) = recorded_on_a_utf8_branch(&isolated, &[E_ACUTE, E_GRAVE]);
    assert!(text.contains(r#""caf\udce9.txt""#) && text.contains(r#""caf\udce8.txt""#), "{text}");
    let written = written_of(&loads(&text).unwrap()).unwrap();
    let both = [E_ACUTE.to_vec(), E_GRAVE.to_vec()];
    assert_eq!(written.top.as_os_str().as_bytes(), top.as_os_str().as_bytes());
    assert!(written.holding.as_os_str().as_bytes().ends_with(b"bare-\xff"));
    assert_eq!(written.files.iter().map(|(name, _, _)| name.clone()).collect::<Vec<_>>(), both);
    assert_eq!(written.index.iter().map(|(name, _, _)| name.clone()).collect::<Vec<_>>(), both);
    let sorted = [E_GRAVE.to_vec(), E_ACUTE.to_vec()];
    assert_eq!(written.before.keys().cloned().collect::<Vec<_>>(), sorted);
    assert_eq!(written.digests.keys().cloned().collect::<Vec<_>>(), sorted);
}

#[test]
fn apply_refuses_a_recorded_name_no_name_decodes_to_and_a_branch_not_utf8() {
    let isolated = Isolated::new("govern-apply-refuses-a-name").unwrap();
    let (text, _) = recorded_on_a_utf8_branch(&isolated, &[E_ACUTE]);
    assert!(written_of(&loads(&text).unwrap()).is_some());
    let aliased = text.replace(r#""caf\udce9.txt""#, r#""caf\udcc3\udca9.txt""#);
    assert_ne!(aliased, text);
    assert!(written_of(&loads(&aliased).unwrap()).is_none());
    let (on_a_branch_not_utf8, _) = recorded(&isolated, &[E_ACUTE]);
    assert!(written_of(&loads(&on_a_branch_not_utf8).unwrap()).is_none());
}

/// Write the record of a replay of the names, its branch renamed to one in UTF-8.
fn recorded_on_a_utf8_branch(isolated: &Isolated, names: &[&[u8]]) -> (String, PathBuf) {
    let (text, top) = recorded(isolated, names);
    (text.replace(r#""refs/heads/caf\udce9.txt""#, r#""refs/heads/main""#), top)
}

#[test]
fn an_update_left_in_progress_round_trips_its_folder_names_and_digests_byte_for_byte() {
    let isolated = Isolated::new("govern-arrived-not-utf8").unwrap();
    let into = isolated.folder("hold").unwrap();
    let root = place(isolated.root(), b"work-\xe9");
    let arrived = Arrived {
        root: root.clone(), paths: vec![E_ACUTE.to_vec(), E_GRAVE.to_vec()], mode: "in-progress".into(),
        commit: BLOB.into(), base: BLOB.into(), head: "ref: refs/heads/main".into(), ..Arrived::default()
    };
    let checked = Checked { written: vec![(E_ACUTE.to_vec(), "1".repeat(64)), (E_GRAVE.to_vec(), "2".repeat(64))], ..Checked::default() };
    write_arrived_state(&into, &arrived, "state", &checked).unwrap();
    let text = std::fs::read_to_string(into.join("state.json")).unwrap();
    assert!(text.contains(r#""caf\udce9.txt""#) && text.contains(r#"/work-\udce9""#) && !text.contains('\u{fffd}'), "{text}");
    let read = arrived_of(&loads(&text).unwrap()).unwrap();
    assert_eq!(read.root.as_os_str().as_bytes(), root.as_os_str().as_bytes());
    assert_eq!(read.paths, arrived.paths);
    assert_eq!(read.written, checked.written);
}
