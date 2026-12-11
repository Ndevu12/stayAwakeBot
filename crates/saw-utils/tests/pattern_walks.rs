//! Walking a pattern's matches one at a time, and escaping a text into a pattern, as Python's `re` does.

use saw_utils::patterns::{Pattern, escape};

#[test]
fn matches_from_a_position_are_found_as_finditer_finds_them() {
    let pattern = Pattern::new(r"(?<!a)b+").expect("compiles");
    let found: Vec<(usize, usize)> = pattern.matches_from("bb abb xb", 1).map(|found| found.map(|found| (found.start(), found.end()))).collect::<Result<_, _>>().expect("answers");
    assert_eq!(found, vec![(1, 2), (5, 6), (8, 9)]);
}

#[test]
fn empty_matches_advance_as_finditer_advances() {
    let pattern = Pattern::new(r"x*").expect("compiles");
    let found: Vec<(usize, usize)> = pattern.matches_from("axxb", 0).map(|found| found.map(|found| (found.start(), found.end()))).collect::<Result<_, _>>().expect("answers");
    let all: Vec<(usize, usize)> = pattern.find_all("axxb").expect("answers").iter().map(|found| (found.start(), found.end())).collect();
    assert_eq!(found, all);
}

#[test]
fn a_walk_stops_where_the_caller_stops() {
    let pattern = Pattern::new(r"\d").expect("compiles");
    let first: Vec<String> = pattern.matches_from("1 2 3", 0).take(2).map(|found| found.expect("answers").as_str().to_string()).collect();
    assert_eq!(first, vec!["1", "2"]);
}

#[test]
fn escaping_writes_what_re_escape_writes() {
    assert_eq!(escape("a.b$c-d_e"), r"a\.b\$c\-d_e");
    assert_eq!(escape("x y\t\u{e9}/:"), "x\\ y\\\t\u{e9}/:");
    let literal = "(a|b)*[c]{2}^$";
    assert!(Pattern::new(&escape(literal)).expect("compiles").is_full_match(literal).expect("answers"));
}
