//! saw's folder goes first on the PATH Windows keeps for the user and comes out again byte for byte,
//! and a PATH saw cannot read whole or that would grow too long is left unchanged.

use std::cell::RefCell;
use std::io;

use saw_domains::govern::users_path::{Beside, Change, NotDone, put_first, take_out, with_folder_first, without_folder};
use saw_platform::registry_value::{PLAIN_TEXT, RawValue, StoredValue, TEXT_WITH_VARIABLES};

const SAWS: &str = r"C:\Users\me\.config\saw\govern\bin";
const NUMBER: u32 = 4;
const ALONE: Beside = Beside { systems: "", variable: &no_variable };

fn no_variable(_name: &str) -> Option<String> {
    None
}

fn home(name: &str) -> Option<String> {
    (name == "USERPROFILE").then(|| r"C:\Users\me".to_string())
}

fn value(kind: u32, text: &str) -> RawValue {
    units(kind, &text.encode_utf16().chain([0]).collect::<Vec<_>>())
}

fn units(kind: u32, units: &[u16]) -> RawValue {
    RawValue { kind, data: units.iter().flat_map(|unit| unit.to_le_bytes()).collect() }
}

/// A stored value whose reads after the first can answer something else.
struct Stored {
    held: RefCell<Option<RawValue>>,
    someone_writes_after_the_first_read: Option<RawValue>,
    cuts_what_it_writes: bool,
    reads: RefCell<usize>,
    reads_that_answer: usize,
}

impl Stored {
    fn holding(held: Option<RawValue>) -> Stored {
        Stored { held: RefCell::new(held), someone_writes_after_the_first_read: None, cuts_what_it_writes: false, reads: RefCell::new(0), reads_that_answer: usize::MAX }
    }
}

impl StoredValue for Stored {
    fn read(&self) -> io::Result<Option<RawValue>> {
        *self.reads.borrow_mut() += 1;
        if *self.reads.borrow() > self.reads_that_answer {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if *self.reads.borrow() == 2 && self.someone_writes_after_the_first_read.is_some() {
            *self.held.borrow_mut() = self.someone_writes_after_the_first_read.clone();
        }
        Ok(self.held.borrow().clone())
    }

    fn write(&self, value: &RawValue) -> io::Result<()> {
        let kept = if self.cuts_what_it_writes { value.data.len() / 2 } else { value.data.len() };
        *self.held.borrow_mut() = Some(RawValue { kind: value.kind, data: value.data[..kept].to_vec() });
        Ok(())
    }

    fn remove(&self) -> io::Result<()> {
        *self.held.borrow_mut() = None;
        Ok(())
    }
}

#[test]
fn every_path_comes_back_byte_for_byte_with_its_type() {
    let unpaired = [vec![u16::from(b'C'), u16::from(b':'), u16::from(b'\\'), 0xD800, u16::from(b';')], vec![0]].concat();
    let mut before = vec![None, Some(units(PLAIN_TEXT, &unpaired)), Some(units(TEXT_WITH_VARIABLES, &[u16::from(b'x'), 0, 0]))];
    for kind in [PLAIN_TEXT, TEXT_WITH_VARIABLES] {
        for text in ["", ";", r"%USERPROFILE%\bin", r"C:\a;;C:\b;", r#""C:\with space";C:\Git\cmd"#] {
            before.push(Some(value(kind, text)));
        }
    }
    for before in before {
        let stored = Stored::holding(before.clone());
        assert_eq!(put_first(&stored, SAWS, &ALONE), Ok(true), "{before:?}");
        let installed = stored.held.borrow().clone().unwrap();
        assert!(before.as_ref().is_none_or(|before| before.kind == installed.kind));
        assert!(installed.data.starts_with(&value(PLAIN_TEXT, SAWS).data[..SAWS.len() * 2]), "{before:?}");
        assert_eq!(put_first(&stored, SAWS, &ALONE), Ok(false), "a second install changes nothing");
        assert_eq!(*stored.held.borrow(), Some(installed));
        assert_eq!(take_out(&stored, SAWS, &home), Ok(true));
        assert_eq!(*stored.held.borrow(), before);
        assert_eq!(take_out(&stored, SAWS, &home), Ok(false), "a second uninstall changes nothing");
    }
}

#[test]
fn a_path_changed_since_keeps_every_other_entry() {
    let changed = value(PLAIN_TEXT, &format!(r"C:\new;{SAWS};C:\old"));
    assert_eq!(without_folder(Some(&changed), SAWS, &home), Ok(Change::Write(value(PLAIN_TEXT, r"C:\new;C:\old"))));
    assert_eq!(with_folder_first(Some(&changed), SAWS, &ALONE), Ok(Change::Write(value(PLAIN_TEXT, &format!(r"{SAWS};C:\new;C:\old")))));
    let near = value(PLAIN_TEXT, &format!(r"{SAWS}2;C:\old"));
    assert_eq!(without_folder(Some(&near), SAWS, &home), Ok(Change::Nothing));
}

#[test]
fn a_path_that_is_not_whole_text_is_left_unchanged() {
    let letter = u16::from(b'x');
    let odd = RawValue { kind: PLAIN_TEXT, data: vec![b'x', 0, 0] };
    for held in [value(NUMBER, "x"), odd, units(PLAIN_TEXT, &[letter]), units(PLAIN_TEXT, &[]), units(PLAIN_TEXT, &[letter, 0, letter, 0])] {
        let stored = Stored::holding(Some(held.clone()));
        assert_eq!(put_first(&stored, SAWS, &ALONE), Err(NotDone::NotText));
        assert_eq!(take_out(&stored, SAWS, &home), Err(NotDone::NotText));
        assert_eq!(*stored.held.borrow(), Some(held));
    }
}

#[test]
fn a_path_changed_while_saw_reads_it_is_left_to_the_other_writer() {
    let theirs = value(PLAIN_TEXT, r"C:\theirs");
    let stored = Stored { someone_writes_after_the_first_read: Some(theirs.clone()), ..Stored::holding(Some(value(PLAIN_TEXT, r"C:\before"))) };
    assert_eq!(put_first(&stored, SAWS, &ALONE), Err(NotDone::ChangedMeanwhile));
    assert_eq!(*stored.held.borrow(), Some(theirs));
    let cut = Stored { cuts_what_it_writes: true, ..Stored::holding(None) };
    assert_eq!(put_first(&cut, SAWS, &ALONE), Err(NotDone::ReadsBackDifferently));
    let hidden = Stored { reads_that_answer: 2, ..Stored::holding(None) };
    assert!(matches!(put_first(&hidden, SAWS, &ALONE), Err(NotDone::NotReadBack(_))));
    let closed = Stored { reads_that_answer: 1, ..Stored::holding(None) };
    assert!(matches!(put_first(&closed, SAWS, &ALONE), Err(NotDone::NotRead(_))));
    assert_eq!(*closed.held.borrow(), None);
}

#[test]
fn a_folder_path_cannot_name_and_a_path_with_no_room_are_refused() {
    for folder in ["", r"C:\a;b", r"C:\100%\b", "C:\\a\"b"] {
        assert_eq!(with_folder_first(None, folder, &ALONE), Err(NotDone::FolderNotForPath), "{folder}");
    }
    let full = value(PLAIN_TEXT, &"x".repeat(32_760));
    assert_eq!(with_folder_first(Some(&full), SAWS, &ALONE), Err(NotDone::TooLong));
}

#[test]
fn saws_folder_leaves_in_every_spelling() {
    let spellings = [&SAWS.to_uppercase(), &format!(r"{SAWS}\"), &format!(r#" "{SAWS}""#), &SAWS.replace('\\', "/"), r"%USERPROFILE%\.config\saw\govern\bin"];
    for spelling in spellings {
        let held = value(TEXT_WITH_VARIABLES, &format!(r"C:\a;{spelling};;C:\b"));
        assert_eq!(without_folder(Some(&held), SAWS, &home), Ok(Change::Write(value(TEXT_WITH_VARIABLES, r"C:\a;;C:\b"))), "{spelling}");
    }
    let plain = value(PLAIN_TEXT, r"C:\a;%USERPROFILE%\.config\saw\govern\bin");
    assert_eq!(without_folder(Some(&plain), SAWS, &home), Ok(Change::Nothing), "a plain value keeps its % as they are");
}

#[test]
fn a_path_cmd_reads_whole_is_never_made_too_long_for_it() {
    let room = |systems: &str, users: &str| {
        let beside = Beside { systems, variable: &|name| (name == "LONG").then(|| "y".repeat(4_000)) };
        with_folder_first(Some(&value(TEXT_WITH_VARIABLES, users)), SAWS, &beside)
    };
    let systems = "x".repeat(4_170);
    assert_eq!(room(&systems, r"%LONG%\a"), Err(NotDone::TooLong), "the variable is counted by its value");
    assert!(matches!(room(&systems, "a"), Ok(Change::Write(_))));
    assert!(matches!(room(&systems, r"%LONG%\a;%LONG%\b"), Ok(Change::Write(_))), "cmd did not read it before");
    assert_eq!(room(&systems, &format!(r"{SAWS};%LONG%\a")), Ok(Change::Nothing));
}

#[test]
fn a_path_longer_than_windows_gives_a_program_is_left_unchanged() {
    let path = |length: usize| Some(value(PLAIN_TEXT, &"u".repeat(length)));
    let refused = |systems: usize, held: Option<RawValue>| {
        let stored = Stored::holding(held.clone());
        let done = put_first(&stored, SAWS, &Beside { systems: &"s".repeat(systems), variable: &no_variable });
        assert!(done.is_ok() || *stored.held.borrow() == held, "nothing is written");
        done == Err(NotDone::TooLong)
    };
    assert!(refused(20_000, path(12_740)), "the system's PATH counts");
    assert!(!refused(20_000, path(12_700)));
    assert!(refused(20_000, path(13_000)), "it was too long before");
    assert!(refused(33_000, Some(value(PLAIN_TEXT, SAWS))), "it is too long with saw's folder first already");
}
