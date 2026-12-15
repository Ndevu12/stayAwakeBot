//! A saw harden denial is read back only from an empty folder whose flag is set, and the `lsattr`
//! line, the login name and the presence checks are read as main reads them.

use std::collections::BTreeMap;

use saw_platform::env::Environment;
use saw_platform::files::presence::{Grade, grade};
use saw_platform::host_denial::{empty_folder, held_by, held_by_us, lsattr_says_immutable};
use saw_platform::host_names::login_name;
use saw_platform::sandbox::Isolated;

#[test]
fn an_lsattr_line_says_immutable_only_when_its_flags_field_holds_i() {
    assert!(lsattr_says_immutable(Some(0), "----i---------e------- /x\n"));
    assert!(lsattr_says_immutable(Some(0), "\t----i--\t/x"));
    assert!(!lsattr_says_immutable(Some(0), "--------------e------- /x\n"));
    assert!(!lsattr_says_immutable(Some(1), "----i--- /x"));
    assert!(!lsattr_says_immutable(None, "----i--- /x"));
    assert!(!lsattr_says_immutable(Some(0), ""));
    assert!(!lsattr_says_immutable(Some(0), "--i1-- /x"));
}

#[test]
fn a_folder_without_the_flag_holds_no_denial() {
    let isolated = Isolated::new("host-denial-none").expect("sandbox");
    let empty = isolated.folder("empty").expect("folder");
    let full = isolated.folder("full").expect("folder");
    isolated.file("full/x", b"x").expect("file");
    let file = isolated.file("file", b"x").expect("file");
    let env = isolated.sandbox().env();
    assert!(empty_folder(&empty));
    assert!(!empty_folder(&full));
    for path in [&empty, &full, &file, &isolated.root().join("missing")] {
        assert_eq!(held_by(path, env), None);
        assert!(!held_by_us(path, env));
    }
}

#[test]
fn the_login_name_is_the_first_of_the_variables_main_reads() {
    let named = |pairs: &[(&str, &str)]| {
        let variables: BTreeMap<String, String> = pairs.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect();
        login_name(&Environment::from_variables(variables)).map(|name| name.with_surrogates_replaced())
    };
    assert_eq!(named(&[("USERNAME", "fourth"), ("LNAME", "third")]).as_deref(), Some("third"));
    assert_eq!(named(&[("LOGNAME", "first"), ("USER", "second")]).as_deref(), Some("first"));
    assert_eq!(named(&[("USER", ""), ("USERNAME", "fourth")]).as_deref(), Some("fourth"));
}

#[test]
fn a_look_at_a_path_grades_it_readable_absent_or_unverified() {
    let isolated = Isolated::new("host-denial-grade").expect("sandbox");
    let folder = isolated.folder("folder").expect("folder");
    let file = isolated.file("file", b"x").expect("file");
    assert_eq!(grade(&folder), Grade::Readable);
    assert_eq!(grade(&file), Grade::Readable);
    assert_eq!(grade(&isolated.root().join("missing")), Grade::Absent);
    #[cfg(unix)]
    {
        let pipe = isolated.pipe("pipe").expect("pipe");
        assert_eq!(grade(&pipe), Grade::Unverified);
    }
}
