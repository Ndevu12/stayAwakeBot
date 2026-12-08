use saw_detect::patterns::{Pattern, PatternError};

#[test]
fn a_leading_look_behind_and_a_trailing_look_ahead_keep_the_span_main_reports() {
    let pattern = Pattern::ignoring_case(r"(?<![\w-])--yolo(?![\w-])").expect("compiles");
    let found = pattern.search("a-b--yolo --YOLO").expect("matches");
    assert_eq!((found.start(), found.end(), found.as_str()), (10, 16, "--YOLO"));
}

#[test]
fn a_search_from_a_position_still_looks_behind_it() {
    let pattern = Pattern::new(r"(?<!a)b").expect("compiles");
    assert!(pattern.search_from("ab", 1).is_none());
    assert_eq!(pattern.search_from("xb", 1).map(|found| found.start()), Some(1));
}

#[test]
fn a_look_ahead_inside_the_pattern_is_refused() {
    assert!(matches!(Pattern::new(r"a(?=b)c"), Err(PatternError::Unsupported(_))));
    assert!(matches!(Pattern::new(r"(a)\1"), Err(PatternError::Unsupported(_))));
    assert!(matches!(Pattern::new(r"a{2,1}"), Err(PatternError::Invalid(_))));
}

#[test]
fn white_space_and_word_classes_read_as_main_reads_them() {
    assert!(Pattern::new(r"\s").expect("compiles").is_match("\x1c"));
    assert!(Pattern::new(r"\w").expect("compiles").is_match("\u{00b2}"));
    assert!(!Pattern::new(r"\w").expect("compiles").is_match("\u{0301}"));
}

#[test]
fn an_i_matches_the_dotted_and_dotless_i_when_case_is_ignored() {
    let pattern = Pattern::ignoring_case(r"fil[a-z]").expect("compiles");
    assert!(pattern.is_match("F\u{130}L\u{131}"));
    assert!(!Pattern::new(r"fil").expect("compiles").is_match("f\u{130}l"));
}
