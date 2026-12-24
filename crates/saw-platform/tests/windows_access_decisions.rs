//! Who a Windows denial or link is trusted from, read from owners and permissions lists, and the
//! exact command that changes an owner or a lock, as main decides them.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use saw_platform::programs::Runner;
use saw_platform::windows_security::access_list::{ALLOWED, AccessEntry, DENIED, INHERIT_ONLY, denies_writes, others_may_write};
use saw_platform::windows_security::{ADMINISTRATORS, OWNER_RIGHTS, SYSTEM, belongs_to_account, deny_writes, give_to, give_to_administrators, grade, placed_by_trusted, trusted_owner};

const ACTING: &str = "S-1-5-21-1";
const ANOTHER: &str = "S-1-5-21-2";
const USERS: &str = "S-1-5-32-545";
const ADD_FILE: u32 = 0x0002;
const READ_AND_RUN: u32 = 0x0012_00A9;
const WRITE_DAC: u32 = 0x0004_0000;
const GENERIC_ALL: u32 = 0x1000_0000;

fn entry(kind: u8, flags: u8, rights: u32, account: &str) -> Option<AccessEntry> {
    Some(AccessEntry { kind, flags, rights, account: Some(account.to_string()) })
}

#[test]
fn an_administrator_is_not_the_acting_account() {
    assert_eq!(grade(Some(ADMINISTRATORS), Some(ACTING)), "root");
    assert_eq!(grade(Some(SYSTEM), Some(ACTING)), "root");
    assert_eq!(grade(Some(ACTING), Some(ACTING)), "self");
    assert_eq!(grade(Some("s-1-5-21-1"), Some(ACTING)), "self");
    assert_eq!(grade(Some(ANOTHER), Some(ACTING)), "other");
    assert_eq!(grade(None, Some(ACTING)), "other");
    assert_eq!(grade(Some(""), Some("")), "other");
}

#[test]
fn an_elevated_administrator_owns_what_the_administrators_group_owns() {
    for owner in [ACTING, "s-1-5-21-1", ADMINISTRATORS] {
        assert!(belongs_to_account(Some(owner), Some(ACTING), true), "{owner}");
    }
    for owner in [Some(ANOTHER), Some(USERS), Some(SYSTEM), Some(""), None] {
        assert!(!belongs_to_account(owner, Some(ACTING), true), "{owner:?}");
    }
}

#[test]
fn a_process_that_is_not_elevated_owns_only_what_its_account_owns() {
    assert!(belongs_to_account(Some(ACTING), Some(ACTING), false));
    for owner in [Some(ADMINISTRATORS), Some(SYSTEM), Some(ANOTHER), Some(USERS), Some(""), None] {
        assert!(!belongs_to_account(owner, Some(ACTING), false), "{owner:?}");
    }
}

#[test]
fn nothing_belongs_to_an_account_that_has_no_name() {
    for account in [Some(""), None] {
        for owner in [Some(ADMINISTRATORS), Some(ACTING), Some(""), None] {
            assert!(!belongs_to_account(owner, account, true), "{owner:?} for {account:?}");
        }
    }
}

#[test]
fn a_link_is_trusted_only_from_the_system_an_administrator_or_the_acting_account() {
    for owner in [SYSTEM, ADMINISTRATORS, ACTING] {
        assert!(trusted_owner(Some(owner), Some(ACTING), false), "{owner}");
    }
    for owner in [Some(ANOTHER), Some(USERS), Some(""), None] {
        assert!(!trusted_owner(owner, Some(ACTING), false), "{owner:?}");
    }
}

#[test]
fn as_an_administrator_the_acting_accounts_own_link_is_not_trusted() {
    assert!(!trusted_owner(Some(ACTING), Some(ACTING), true));
    for owner in [SYSTEM, ADMINISTRATORS] {
        assert!(trusted_owner(Some(owner), Some(ACTING), true), "{owner}");
    }
}

#[test]
fn only_trusted_accounts_changing_a_folder_leave_it_closed_to_others() {
    let trusted = [ACTING, SYSTEM];
    let closed = vec![entry(ALLOWED, 0, GENERIC_ALL, SYSTEM), entry(ALLOWED, 0, ADD_FILE, "s-1-5-21-1"), entry(ALLOWED, 0, READ_AND_RUN, USERS)];
    assert!(!others_may_write(Some(&closed), &trusted));
    for opening in [entry(ALLOWED, 0, ADD_FILE, USERS), entry(ALLOWED, 0, WRITE_DAC, ANOTHER), entry(ALLOWED, 0, GENERIC_ALL, ANOTHER)] {
        let mut list = closed.clone();
        list.push(opening.clone());
        assert!(others_may_write(Some(&list), &trusted), "{opening:?}");
    }
}

#[test]
fn a_folder_whose_permissions_cannot_be_read_is_taken_as_open_to_others() {
    let trusted = [ACTING];
    assert!(others_may_write(None, &trusted));
    assert!(others_may_write(Some(&[None]), &trusted));
    assert!(others_may_write(Some(&[entry(5, 0, 0, ACTING)]), &trusted));
    let unnamed = Some(AccessEntry { kind: ALLOWED, flags: 0, rights: ADD_FILE, account: None });
    assert!(others_may_write(Some(&[unnamed]), &trusted));
}

#[test]
fn denials_and_entries_only_inherited_do_not_open_a_folder() {
    let list = vec![entry(DENIED, 0, GENERIC_ALL, ANOTHER), entry(ALLOWED, INHERIT_ONLY, GENERIC_ALL, ANOTHER)];
    assert!(!others_may_write(Some(&list), &[ACTING]));
}

#[test]
fn a_link_counts_as_placed_by_trusted_only_where_its_folder_is_closed_to_others() {
    let closed = vec![entry(ALLOWED, 0, GENERIC_ALL, SYSTEM), entry(ALLOWED, 0, GENERIC_ALL, OWNER_RIGHTS), entry(ALLOWED, 0, GENERIC_ALL, ACTING)];
    assert!(placed_by_trusted(Some(ACTING), Some(&[]), Some(ACTING), Some(&closed), Some(ACTING), false));
    assert!(!placed_by_trusted(Some(ANOTHER), Some(&[]), Some(ACTING), Some(&closed), Some(ACTING), false));
    assert!(!placed_by_trusted(Some(ACTING), Some(&[]), Some(ANOTHER), Some(&closed), Some(ACTING), false));
    assert!(!placed_by_trusted(Some(ACTING), Some(&[]), Some(ACTING), None, Some(ACTING), false));
    let open = [closed.clone(), vec![entry(ALLOWED, 0, ADD_FILE, USERS)]].concat();
    assert!(!placed_by_trusted(Some(ACTING), Some(&[]), Some(ACTING), Some(&open), Some(ACTING), false));
}

#[test]
fn as_an_administrator_a_link_is_trusted_only_from_administrators_where_only_they_write() {
    let theirs = vec![entry(ALLOWED, 0, GENERIC_ALL, ADMINISTRATORS), entry(ALLOWED, 0, GENERIC_ALL, SYSTEM)];
    assert!(placed_by_trusted(Some(ADMINISTRATORS), Some(&[]), Some(ADMINISTRATORS), Some(&theirs), Some(ACTING), true));
    assert!(!placed_by_trusted(Some(ACTING), Some(&[]), Some(ADMINISTRATORS), Some(&theirs), Some(ACTING), true));
    let acting_writes = [theirs.clone(), vec![entry(ALLOWED, 0, ADD_FILE, ACTING)]].concat();
    assert!(!placed_by_trusted(Some(ADMINISTRATORS), Some(&[]), Some(ADMINISTRATORS), Some(&acting_writes), Some(ACTING), true));
}

#[test]
fn a_lock_is_read_from_a_denial_of_writes_to_that_account() {
    let list = vec![None, entry(DENIED, 0, 0x0001_0000, "s-1-5-21-1"), entry(DENIED, 0, READ_AND_RUN, ANOTHER)];
    assert!(denies_writes(&list, ACTING));
    assert!(!denies_writes(&list, ANOTHER));
    assert!(!denies_writes(&list, ""));
    assert!(!denies_writes(&[entry(ALLOWED, 0, GENERIC_ALL, ACTING)], ACTING));
}

/// Answers every command with the given exit code and keeps what it was asked.
struct Recording {
    seen: RefCell<Vec<Vec<String>>>,
    code: i32,
}

impl Runner for Recording {
    fn run(&self, argv: &[String], _env: Option<&BTreeMap<OsString, OsString>>) -> std::io::Result<Option<i32>> {
        self.seen.borrow_mut().push(argv.to_vec());
        Ok(Some(self.code))
    }
}

fn program() -> PathBuf {
    PathBuf::from(r"C:\Windows\System32\icacls.exe")
}

#[test]
fn the_account_is_denied_adding_anything_and_counts_only_once_read_back() {
    let runner = Recording { seen: RefCell::new(Vec::new()), code: 0 };
    let program = program();
    let locked = deny_writes(Path::new("folder"), ACTING, &runner, Some(&program));
    let expected = [program.display().to_string(), "folder".into(), "/deny".into(), format!("*{ACTING}:(OI)(CI)(WD,AD,DC,DE)"), "/C".into(), "/L".into()];
    assert_eq!(runner.seen.borrow().as_slice(), [expected.to_vec()]);
    assert_eq!(locked, cfg!(windows) && saw_platform::windows_security::write_denied(Path::new("folder"), ACTING));
    assert!(!deny_writes(Path::new("folder"), "", &runner, Some(&program)));
    assert_eq!(runner.seen.borrow().len(), 1);
}

#[test]
fn an_entry_is_given_to_an_account_by_the_system_program_and_counts_only_once_read_back() {
    let isolated = saw_platform::sandbox::Isolated::new("give-to-account").expect("sandbox");
    let folder = isolated.folder("kit").expect("folder");
    let runner = Recording { seen: RefCell::new(Vec::new()), code: 0 };
    let program = program();
    assert!(!give_to(&folder, ANOTHER, &runner, Some(&program)));
    let already_theirs = saw_platform::windows_security::owner_sid(&folder).is_some_and(|owner| owner.eq_ignore_ascii_case(ADMINISTRATORS));
    assert_eq!(give_to_administrators(&folder, &runner, Some(&program)), already_theirs);
    assert!(!give_to(&folder, "", &runner, Some(&program)));
    let shown = folder.display().to_string();
    let asked = |sid: &str| vec![program.display().to_string(), shown.clone(), "/setowner".into(), format!("*{sid}"), "/C".into(), "/L".into()];
    assert_eq!(runner.seen.borrow().as_slice(), [asked(ANOTHER), asked(ADMINISTRATORS)]);
    let refused = Recording { seen: RefCell::new(Vec::new()), code: 1 };
    assert!(!give_to(&folder, ADMINISTRATORS, &refused, Some(&program)));
}

#[test]
fn a_link_anyone_untrusted_may_rewrite_or_re_own_is_not_trusted() {
    let closed = vec![entry(ALLOWED, 0, GENERIC_ALL, SYSTEM), entry(ALLOWED, 0, GENERIC_ALL, ACTING)];
    assert!(placed_by_trusted(Some(ACTING), Some(&closed), Some(ACTING), Some(&closed), Some(ACTING), false));
    for opening in [entry(ALLOWED, 0, ADD_FILE, USERS), entry(ALLOWED, 0, WRITE_DAC, ANOTHER), entry(ALLOWED, 0, GENERIC_ALL, ANOTHER)] {
        let link = [closed.clone(), vec![opening.clone()]].concat();
        assert!(!placed_by_trusted(Some(ACTING), Some(&link), Some(ACTING), Some(&closed), Some(ACTING), false), "{opening:?}");
    }
    assert!(!placed_by_trusted(Some(ACTING), None, Some(ACTING), Some(&closed), Some(ACTING), false));
}

#[test]
fn a_lock_is_lifted_from_a_link_itself_and_counts_only_once_read_back() {
    let runner = Recording { seen: RefCell::new(Vec::new()), code: 0 };
    let program = program();
    let lifted = saw_platform::windows_security::allow_writes(Path::new("link"), ACTING, &runner, Some(&program));
    let expected = [program.display().to_string(), "link".into(), "/remove:d".into(), format!("*{ACTING}"), "/C".into(), "/L".into()];
    assert_eq!(runner.seen.borrow().as_slice(), [expected.to_vec()]);
    assert_eq!(lifted, !saw_platform::windows_security::write_denied(Path::new("link"), ACTING));
}
