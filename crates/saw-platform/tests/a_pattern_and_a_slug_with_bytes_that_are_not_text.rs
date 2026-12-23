//! Tests that a pattern matches the exact bytes of a name, and that a repository's name must be text.

use saw_platform::network::github::slug::is_repository_slug;

#[cfg(target_os = "linux")]
#[test]
fn a_pattern_tells_two_names_apart_by_a_byte_that_is_not_utf_8() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let isolated = saw_platform::sandbox::Isolated::new("glob-bytes").unwrap();
    let name = |bytes: &'static [u8]| isolated.root().join("tree").join(OsStr::from_bytes(bytes));
    for each in [&b"caf\xe9"[..], b"caf\xff", b"cafe"] {
        std::fs::create_dir_all(name(each)).unwrap();
    }
    let found = |pattern: &'static [u8]| {
        let mut found = saw_platform::files::glob(&name(pattern));
        found.sort();
        found
    };
    assert_eq!(found(b"c*\xe9"), [name(b"caf\xe9")]);
    assert_eq!(found(b"caf[\xe9]"), [name(b"caf\xe9")]);
    assert_eq!(found(b"caf[!\xe9]"), [name(b"cafe"), name(b"caf\xff")]);
    assert_eq!(found(b"caf?"), [name(b"cafe"), name(b"caf\xe9"), name(b"caf\xff")]);
    assert_eq!(found(b"caf\xe9"), [name(b"caf\xe9")]);
    assert!(found(b"caf\xe8*").is_empty());
}

#[test]
fn a_repository_name_with_a_byte_that_is_not_text_is_refused() {
    assert!(is_repository_slug("your-org/your-repo"));
    assert!(!is_repository_slug("your-org/caf\u{fffd}"));
}
