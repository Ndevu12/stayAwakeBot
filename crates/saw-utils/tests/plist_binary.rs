//! Binary property lists read into values as `plistlib` reads them.

use saw_utils::data_value::Value;
use saw_utils::plist::{is_binary_plist, read_binary_plist};

/// Lay out a binary property list from its objects' bytes, one-byte offsets and references.
fn binary(objects: &[&[u8]], top: u64) -> Vec<u8> {
    let mut body = b"bplist00".to_vec();
    let mut offsets = Vec::new();
    for object in objects {
        offsets.push(body.len() as u8);
        body.extend_from_slice(object);
    }
    let table = body.len() as u64;
    body.extend_from_slice(&offsets);
    body.extend_from_slice(&[0, 0, 0, 0, 0, 0, 1, 1]);
    for field in [objects.len() as u64, top, table] {
        body.extend_from_slice(&field.to_be_bytes());
    }
    body
}

fn read(objects: &[&[u8]]) -> Option<String> {
    read_binary_plist(&binary(objects, 0)).ok().map(|value| value.repr_text())
}

#[test]
fn a_launch_agent_reads_into_its_keys() {
    let raw = binary(&[b"\xd2\x01\x02\x03\x04", b"\x57Program", b"\x59RunAtLoad", b"\x56/bin/a", b"\x09"], 0);
    assert!(is_binary_plist(&raw));
    let read = read_binary_plist(&raw).unwrap();
    assert_eq!(read.get("Program"), Some(Value::Text("/bin/a".into())));
    assert_eq!(read.get("RunAtLoad"), Some(Value::Bool(true)));
}

#[test]
fn each_scalar_takes_plistlibs_type() {
    assert_eq!(read(&[b"\x00"]).as_deref(), Some("None"));
    assert_eq!(read(&[b"\x0f"]).as_deref(), Some("b''"));
    assert_eq!(read(&[b"\x10\xff"]).as_deref(), Some("255"));
    assert_eq!(read(&[b"\x13\xff\xff\xff\xff\xff\xff\xff\xfe"]).as_deref(), Some("-2"));
    assert_eq!(read(&[b"\x14\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff"]).as_deref(), Some("18446744073709551615"));
    assert_eq!(read(&[b"\x23\x3f\xf8\x00\x00\x00\x00\x00\x00"]).as_deref(), Some("1.5"));
    assert_eq!(read(&[b"\x33\x41\x00\x00\x00\x00\x00\x00\x00"]).as_deref(), Some("datetime.datetime(2001, 1, 2, 12, 24, 32)"));
    assert_eq!(read(&[b"\x61\x00\xe9"]).as_deref(), Some("'\u{e9}'"));
}

#[test]
fn a_uid_writes_as_python_writes_one() {
    let read = read_binary_plist(&binary(&[b"\x80\x03"], 0)).unwrap();
    assert_eq!(read, Value::Uid(3));
    assert_eq!(read.display_text(), "UID(3)");
    assert!(read.is_truthy());
}

#[test]
fn a_collection_that_holds_itself_is_kept_as_one() {
    assert_eq!(read(&[b"\xa1\x00"]).as_deref(), Some("[[...]]"));
    assert_eq!(read(&[b"\xd1\x01\x00", b"\x51k"]).as_deref(), Some("{'k': {...}}"));
}

#[test]
fn a_later_key_takes_the_earlier_keys_place() {
    assert_eq!(read(&[b"\xd2\x01\x02\x03\x04", b"\x09", b"\x10\x01", b"\x51a", b"\x51b"]).as_deref(), Some("{True: 'b'}"));
}

#[test]
fn what_plistlib_refuses_is_refused() {
    let refused: [&[&[u8]]; 8] = [
        &[b"\xd1\x00\x00"],
        &[b"\xa1\x05"],
        &[b"\x61\xd8\x00"],
        &[b"\x52\x80a"],
        &[b"\x8f\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"],
        &[b"\x33\x7f\xf8\x00\x00\x00\x00\x00\x00"],
        &[b"\xc1\x00"],
        &[b"\x0c"],
    ];
    for objects in refused {
        assert_eq!(read(objects), None, "{objects:?}");
    }
    let whole = binary(&[b"\x09"], 0);
    assert!(read_binary_plist(&whole[..whole.len() - 1]).is_err());
    assert!(read_binary_plist(&binary(&[b"\x09"], 1)).is_err());
}
