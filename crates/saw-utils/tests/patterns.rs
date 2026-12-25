use saw_utils::patterns::{Anchor, Pattern, PatternError, STEP_BUDGET, STEPS_PER_BYTE, step_budget};

#[test]
fn a_search_finds_the_match_main_finds() {
    let pattern = Pattern::ignoring_case(r"(?<![\w-])--yolo(?![\w-])").expect("compiles");
    let found = pattern.search("a-b--yolo --YOLO").expect("answers").expect("matches");
    assert_eq!((found.start(), found.end(), found.as_str()), (10, 16, "--YOLO"));
}

#[test]
fn a_search_from_a_position_still_looks_behind_it() {
    let pattern = Pattern::new(r"(?<!a)b").expect("compiles");
    assert!(pattern.search_from("ab", 1).expect("answers").is_none());
    assert_eq!(pattern.search_from("xb", 1).expect("answers").map(|found| found.start()), Some(1));
}

#[test]
fn look_arounds_anywhere_back_references_and_atomic_groups_are_matched() {
    let found = Pattern::new(r"(a)(?=b)b\1(?>c+)d").expect("compiles").search("xabacccd").expect("answers").expect("matches");
    assert_eq!((found.as_str(), found.group(1)), ("abacccd", Some("a")));
    assert!(Pattern::new(r"a*+a").expect("compiles").search("aaa").expect("answers").is_none());
}

#[test]
fn a_construct_this_engine_refuses_and_an_invalid_pattern_are_told_apart() {
    assert!(matches!(Pattern::new(r"(?x)a b"), Err(PatternError::Unsupported(_))));
    assert!(matches!(Pattern::new(r"(a)(?(1)b)"), Err(PatternError::Unsupported(_))));
    assert!(matches!(Pattern::new(r"a{2,1}"), Err(PatternError::Invalid(_))));
    assert!(matches!(Pattern::new(r"(?<=a+)b"), Err(PatternError::Invalid(_))));
}

#[test]
fn a_search_past_its_budget_is_an_error_never_a_miss() {
    let pattern = Pattern::new(r"(?:a|a)*b").expect("compiles");
    let text = "a".repeat(40);
    assert!(matches!(pattern.run(&text, 0, Anchor::Search, 10_000), Err(PatternError::Exhausted(_))));
}

#[test]
fn a_long_text_gets_a_budget_that_grows_with_it() {
    assert_eq!(step_budget(""), STEP_BUDGET);
    let long = "a".repeat(3_000_000);
    assert_eq!(step_budget(&long), 3_000_000 * STEPS_PER_BYTE);
}

#[test]
fn classes_read_characters_as_main_reads_them() {
    assert!(Pattern::new(r"\s").expect("compiles").is_match("\x1c").expect("answers"));
    assert!(Pattern::new(r"\w").expect("compiles").is_match("\u{00b2}").expect("answers"));
    assert!(!Pattern::new(r"\w").expect("compiles").is_match("\u{0301}").expect("answers"));
    assert!(!Pattern::ignoring_case(r"\w").expect("compiles").is_match("\u{0345}").expect("answers"));
}

#[test]
fn ignoring_case_folds_as_sre_folds() {
    let pattern = Pattern::ignoring_case(r"fil[a-z]").expect("compiles");
    assert!(pattern.is_match("F\u{130}L\u{131}").expect("answers"));
    assert!(!Pattern::new(r"fil").expect("compiles").is_match("f\u{130}l").expect("answers"));
    assert!(Pattern::ignoring_case("k").expect("compiles").is_match("\u{212a}").expect("answers"));
}

#[test]
fn text_holding_lone_surrogates_is_matched_code_point_for_code_point() {
    let points = [u32::from('x'), 0xd800, 0xdbff, u32::from('y')];
    let repeated = Pattern::new(r"(.)\1").expect("compiles");
    assert!(!repeated.is_match_code_points(&points).expect("answers"));
    assert!(repeated.is_match_code_points(&[0xd800, 0xd800]).expect("answers"));
    assert!(Pattern::new(r"[퟿-]").expect("compiles").is_match_code_points(&points).expect("answers"));
    assert!(!Pattern::new(r"�").expect("compiles").is_match_code_points(&points).expect("answers"));
    let found = Pattern::new(r"\W+").expect("compiles").run_code_points(&points, 0, Anchor::Search).expect("answers").expect("matches");
    assert_eq!((found.start, found.end), (1, 3));
}

#[test]
fn code_points_answer_as_the_same_text_does_and_a_point_past_unicode_is_an_error() {
    let pattern = Pattern::ignoring_case(r"curl\b.*\|\s*sh").expect("compiles");
    let text = "CURL \u{e9} | sh";
    let points: Vec<u32> = text.chars().map(u32::from).collect();
    assert_eq!(pattern.is_match_code_points(&points), pattern.is_match(text));
    assert!(matches!(pattern.is_match_code_points(&[0x11_0000]), Err(PatternError::Invalid(_))));
}
