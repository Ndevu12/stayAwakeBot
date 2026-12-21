//! A file checkout and a squash merge change the working tree without moving HEAD.

use saw_cli::commands::hook::arrival::head_holds_what_arrived;

fn args(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| word.to_string()).collect()
}

#[test]
fn a_branch_checkout_a_merge_and_a_rewrite_land_in_head() {
    assert!(head_holds_what_arrived("post-checkout", &args(&["a", "b", "1"])));
    assert!(head_holds_what_arrived("post-merge", &args(&["0"])));
    assert!(head_holds_what_arrived("post-rewrite", &args(&["rebase"])));
}

#[test]
fn a_file_checkout_and_a_squash_merge_leave_head_where_it_was() {
    assert!(!head_holds_what_arrived("post-checkout", &args(&["a", "a", "0"])));
    assert!(!head_holds_what_arrived("post-merge", &args(&["1"])));
}
