use saw_utils::characters::{casefold, decimal_value, is_alnum, is_digit, is_identifier, is_line_boundary, is_printable, is_space, is_word};

#[test]
fn the_rules_read_characters_as_main_reads_them() {
    assert!(is_space('\x1c') && is_space('\u{3000}') && !is_space('\u{200b}'));
    assert!(is_alnum('\u{00b2}') && !is_alnum('\u{0301}') && !is_alnum('_') && is_word('_'));
    assert_eq!(decimal_value('\u{0663}'), Some(3));
    assert_eq!(decimal_value('\u{00b2}'), None);
    assert!(is_printable(' ') && !is_printable('\u{00a0}') && !is_printable('\n'));
    assert!(is_line_boundary('\u{1e}') && !is_line_boundary('\u{1f}'));
}

#[test]
fn the_text_rules_read_text_as_main_reads_it() {
    assert_eq!(casefold("Stra\u{df}e \u{fb01}sh \u{17f}H \u{3a3}\u{345}"), "strasse fish sh \u{3c3}\u{3b9}");
    assert!(is_digit('\u{00b2}') && is_digit('\u{0663}') && !is_digit('\u{00bd}') && !is_digit('x'));
    assert!(is_identifier("_a1") && is_identifier("\u{2160}x") && !is_identifier("1a") && !is_identifier(""));
    assert!(!is_identifier("a\u{00b9}") && !is_identifier("\u{2e2f}") && is_identifier("a\u{200d}"));
}
