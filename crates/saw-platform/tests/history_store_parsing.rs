//! Tests for reading what git and Git LFS write: a `cat-file --batch` stream, a tree object's
//! entries and modes, and a Git LFS pointer.

use saw_platform::programs::git::lfs::{checked_out_object, named_object, only_a_pointer};
use saw_platform::programs::git::object_batch::batch_objects;
use saw_platform::programs::git::stored::{EntryKind, EntryType, entry_kind, tree_entries};

const OID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn pointer(size: &str) -> Vec<u8> {
    format!("version https://git-lfs.github.com/spec/v1\noid sha256:{OID}\nsize {size}\n").into_bytes()
}

#[test]
fn a_batch_stream_is_framed_into_whole_and_cut_objects() {
    let framed = batch_objects(b"a blob 3\nabc\nb missing\nc tree 9\nshort");
    assert_eq!(framed, vec![
        ("a".into(), "blob".into(), b"abc".to_vec(), true),
        (String::new(), String::new(), Vec::new(), false),
        ("c".into(), "tree".into(), b"short".to_vec(), false),
    ]);
}

#[test]
fn a_tree_is_split_at_the_length_of_its_own_ids() {
    for id_bytes in [20, 32] {
        let id = vec![0xab; id_bytes];
        let mut body = b"100644 a.txt\0".to_vec();
        body.extend(&id);
        body.extend(b"40000 dir\0");
        body.extend(&id);
        let (entries, ended) = tree_entries(&body, id_bytes);
        let names: Vec<&[u8]> = entries.iter().map(|(_, name, _)| name.as_slice()).collect();
        assert_eq!((names, ended), (vec![&b"a.txt"[..], &b"dir"[..]], true));
        assert_eq!(entries[0].2, "ab".repeat(id_bytes));
    }
    let (entries, ended) = tree_entries(b"100644 cut\0abc", 20);
    assert_eq!((entries.len(), ended), (0, false));
}

#[test]
fn a_mode_is_read_as_pythons_int_reads_it_in_base_eight() {
    let file = EntryKind::Stored(EntryType::File);
    for mode in ["100644", "100664", "+100644", "0o100644", "0O_100644", "1_00644", "\t100644 ", "-100000"] {
        assert_eq!(entry_kind(mode.as_bytes()), file, "{mode:?}");
    }
    assert_eq!(entry_kind(b"40000"), EntryKind::Tree);
    assert_eq!(entry_kind(b"120000"), EntryKind::Stored(EntryType::Link));
    assert_eq!(entry_kind(b"160000"), EntryKind::Stored(EntryType::Gitlink));
    for mode in ["777777", "1__0644", "_100644", "100644_", "12x", "", "0o", "1\x1c00644", "\u{0661}00644"] {
        assert_eq!(entry_kind(mode.as_bytes()), EntryKind::Unknown, "{mode:?}");
    }
}

#[test]
fn a_pointer_is_read_strictly_as_git_lfs_decodes_it_and_loosely_as_lines() {
    let named = Some((OID.to_string(), 12));
    assert_eq!((only_a_pointer(&pointer("12")), checked_out_object(&pointer("12")), named_object(&pointer("12"))), (true, named.clone(), named.clone()));
    let spaced = [b"\xc2\xa0".as_slice(), &pointer("12"), b"\xe3\x80\x80"].concat();
    assert_eq!((only_a_pointer(&spaced), checked_out_object(&spaced)), (false, named.clone()));
    let reordered = format!("version https://git-lfs.github.com/spec/v1\nsize 12\noid sha256:{OID}\n");
    assert_eq!((checked_out_object(reordered.as_bytes()), named_object(reordered.as_bytes())), (None, named.clone()));
    assert_eq!(named_object(&pointer("+12")), named);
    assert_eq!(named_object(&pointer("-5")), None);
    let long = [pointer("12"), vec![b'x'; 2000]].concat();
    assert_eq!((only_a_pointer(&long), named_object(&long)), (false, None));
}

#[test]
fn a_size_past_the_largest_is_held_as_the_largest() {
    let huge = pointer("99999999999999999999999");
    assert_eq!(named_object(&huge), Some((OID.to_string(), u64::MAX)));
    assert_eq!(checked_out_object(&huge), None);
    assert_eq!(checked_out_object(&pointer("9223372036854775808")), None);
    assert_eq!(checked_out_object(&pointer("9223372036854775807")), Some((OID.to_string(), 9_223_372_036_854_775_807)));
}
