//! Branch names are one ref-safe segment, and a taken name gives way to a numbered sibling.

use saw_git::naming::{choose_branch, is_branch_name, passed_over, ref_safe_segment};

#[test]
fn text_is_reduced_to_one_ref_safe_segment() {
    assert_eq!(ref_safe_segment("feature/x y", 60, "base"), "feature-x-y");
    assert_eq!(ref_safe_segment("..a..b--", 60, "base"), "a-b");
    assert_eq!(ref_safe_segment("/../", 60, "base"), "base");
    assert_eq!(ref_safe_segment("abcdef", 3, "base"), "abc");
}

#[test]
fn a_segment_cut_short_ends_as_a_whole_one_does() {
    for (text, limit, cut) in [("release-v1.2", 11, "release-v1"), ("release-v1-2", 11, "release-v1"), ("npm.lock.lock-file", 13, "npm"), ("npm.lockfile", 11, "npm.lockfil"), (".lock", 5, "lock")] {
        assert_eq!(ref_safe_segment(text, limit, "base"), cut, "{text}");
    }
}

#[test]
fn a_taken_name_gives_way_to_the_first_free_sibling() {
    let taken = ["fix", "fix-2"];
    let chosen = choose_branch("fix", &mut |name| taken.contains(&name), &mut |_| false, 20);
    assert_eq!(chosen, "fix-3");
    assert_eq!(passed_over("fix", &chosen, 20), ["fix", "fix-2"]);
    assert_eq!(choose_branch("fix", &mut |_| true, &mut |_| false, 3), "fix");
    assert_eq!(choose_branch("fix", &mut |_| true, &mut |name| name == "fix", 3), "fix");
}

#[test]
fn a_branch_name_is_one_git_would_create() {
    for name in ["main", "release/2.0", "a@b", "C++", "x]y", "&a", "été", "a,b", "say\"hi"] {
        assert!(is_branch_name(name), "{name}");
    }
    for name in ["", "@", "-x", "a b", "a..b", "a/", "/a", "a//b", ".a", "a/.b", "a.lock", "a.lock/b", "a.", "a@{b", "a~1", "a^", "a:b", "a?", "a*", "a[b", "a\\b", "a\nb", "a\u{7f}"] {
        assert!(!is_branch_name(name), "{name}");
    }
}
