//! The mount table is read field by field, like the kernel writes it, its octal escapes undone.

use std::collections::BTreeSet;
use std::path::PathBuf;

use saw_platform::mount_points::mount_points_in;

fn listed(table: &[u8]) -> BTreeSet<PathBuf> {
    mount_points_in(table)
}

#[test]
fn each_line_names_its_fifth_field_with_escapes_undone() {
    let table = b"22 1 0:21 / / rw - ext4 /dev/root rw\n\
                  36 22 0:31 / /mnt/with\\040space rw - tmpfs tmpfs rw\n\
                  37 22 0:32 / /back\\134slash\\011tab rw - tmpfs tmpfs rw\n\
                  38 22 0:33 / /not\\08 rw\n\
                  short line\n\n";
    let expected: BTreeSet<PathBuf> = ["/", "/mnt/with space", "/back\\slash\ttab", "/not\\08"].iter().map(PathBuf::from).collect();
    assert_eq!(listed(table), expected);
}

#[test]
fn a_byte_of_a_name_stays_in_the_name() {
    let table = "40 22 0:34 / /mnt/\u{e0}\u{a0}x rw - tmpfs tmpfs rw\n".as_bytes();
    assert_eq!(listed(table), BTreeSet::from([PathBuf::from("/mnt/\u{e0}\u{a0}x")]));
}

#[test]
fn an_escape_past_one_byte_stays_as_written() {
    assert_eq!(listed(b"1 2 3 4 /a\\777b"), BTreeSet::from([PathBuf::from("/a\\777b")]));
}
