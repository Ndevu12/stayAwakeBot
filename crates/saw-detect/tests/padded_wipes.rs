//! A wipe padded to the largest file saw reads gets main's answer: padding that makes each search
//! cost thousands of steps a byte neither hides the wipe nor stops the search.

use saw_detect::taint::{WipeVerdict, detect_destructive};

/// The largest file saw reads, in bytes.
const LARGEST_FILE: usize = 2_000_000;
const ROOT_WIPE: &str = "destructive intent: recursively walks the filesystem root (/) and DELETES files (recoverable \u{2014} image the disk before use)";
const WALKS_AND_DELETES: &str = "destructive intent: recursively walks the user's home directory and DELETES files (recoverable \u{2014} image the disk before use)";

/// Pad a text to the largest file saw reads: a head, a unit repeated, and a tail.
fn padded(head: &str, unit: &str, tail: &str) -> String {
    let count = (LARGEST_FILE - head.len() - tail.len()) / unit.len();
    let text = [head, &unit.repeat(count), tail].concat();
    assert!(text.len() <= LARGEST_FILE && text.len() + unit.len() > LARGEST_FILE);
    text
}

fn assert_plain_wipe(text: &str) {
    let expected = WipeVerdict { secure: false, reason: WALKS_AND_DELETES.to_string(), gated: false };
    assert_eq!(detect_destructive(text), Ok(Some(expected)));
}

#[test]
fn a_wipe_before_walks_padded_to_the_largest_file_is_found() {
    assert_plain_wipe(&padded(concat!("rm -", "rf ~\n"), "find ", ""));
}

#[test]
fn a_wipe_after_recursive_deletes_padded_to_the_largest_file_is_found() {
    assert_plain_wipe(&padded("", concat!("rm -", "rf "), concat!("rm -", "rf ~\n")));
}

#[test]
fn a_wipe_of_a_walked_home_after_rmsync_padding_to_the_largest_file_is_found() {
    assert_plain_wipe(&padded("", "rmSync(", concat!("\nreaddirSync(o", "s.homedir()); unlinkSync(x)\n")));
}

/// A name of `$`-joined letters has a word boundary between every two characters, so the search
/// for a deleted name tries every end of it under each window: about 20,000 steps a byte.
#[test]
fn a_root_wipe_beside_a_long_dollar_joined_name_is_found() {
    let text = format!("{} /\n{}{}", concat!("rm -", "rf"), "rmSync(", "a$".repeat(20_000));
    let expected = WipeVerdict { secure: false, reason: ROOT_WIPE.to_string(), gated: false };
    assert_eq!(detect_destructive(&text), Ok(Some(expected)));
}

/// Main's flag run tries every place `rf` can split it under every space it gives back: at 1,805
/// bytes main takes 15 s to find nothing, and at 20,005 bytes it would take about half an hour.
#[test]
fn a_long_rm_flag_run_before_long_spaces_is_not_a_wipe() {
    for (pairs, spaces) in [(450, 900), (5_000, 10_000)] {
        let text = format!("rm -{}{};", "rf".repeat(pairs), " ".repeat(spaces));
        assert_eq!(detect_destructive(&text), Ok(None));
    }
}
