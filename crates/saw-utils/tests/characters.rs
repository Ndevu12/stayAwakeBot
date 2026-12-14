use saw_utils::characters::{
    capitalize,
    casefold, decimal_value, is_alnum, is_alpha, is_control_or_line_separator, is_digit, is_identifier, is_line_boundary, is_printable, is_space, is_word,
    lowercase_text, upper,
};

#[test]
fn the_rules_read_characters_as_main_reads_them() {
    assert!(is_space('\x1c') && is_space('\u{3000}') && !is_space('\u{200b}'));
    assert!(is_alnum('\u{00b2}') && !is_alnum('\u{0301}') && !is_alnum('_') && is_word('_'));
    assert!(is_alpha('\u{4e00}') && is_alpha('\u{02b0}') && !is_alpha('\u{00b2}') && !is_alpha('\u{0301}') && !is_alpha('_'));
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

#[test]
fn text_lowers_as_str_lower_lowers_it() {
    assert_eq!(lowercase_text("\u{130}A\u{212a}"), "i\u{307}ak");
    assert_eq!(lowercase_text("\u{3a3}"), "\u{3c3}");
    assert_eq!(lowercase_text("A\u{3a3}"), "a\u{3c2}");
    assert_eq!(lowercase_text("A\u{3a3}B"), "a\u{3c3}b");
    assert_eq!(lowercase_text("A\u{3a3}'"), "a\u{3c2}'");
    assert_eq!(lowercase_text("A'\u{3a3} 1"), "a'\u{3c2} 1");
    assert_eq!(lowercase_text("A\u{3a3}'B"), "a\u{3c3}'b");
}

#[test]
fn text_is_written_in_capitals_as_str_upper_writes_it() {
    assert_eq!(upper("stra\u{df}e \u{fb01}x \u{1c5}"), "STRASSE FIX \u{1c4}");
    assert_eq!(upper("\u{390}\u{149}"), "\u{399}\u{308}\u{301}\u{2bc}N");
    assert_eq!(upper("\u{19b}\u{264}"), "\u{a7dc}\u{a7cb}");
}

#[test]
fn control_characters_and_line_separators_are_told_apart_from_spaces() {
    for ch in ['\0', '\u{7f}', '\u{85}', '\u{ad}', '\u{202e}', '\u{2028}', '\u{2029}', '\u{e000}', '\u{378}', '\u{10ffff}'] {
        assert!(is_control_or_line_separator(ch), "{ch:?}");
    }
    for ch in [' ', 'a', '\u{a0}', '\u{3000}', '\u{2027}', '\u{2030}'] {
        assert!(!is_control_or_line_separator(ch), "{ch:?}");
    }
}

#[test]
fn text_is_capitalised_as_str_capitalize_capitalises_it() {
    assert_eq!(capitalize(""), "");
    assert_eq!(capitalize("\u{df}traSSE"), "Sstrasse");
    assert_eq!(capitalize("\u{1c6}EMAL"), "\u{1c5}emal");
    assert_eq!(capitalize("\u{fb01}NAL"), "Final");
    assert_eq!(capitalize("\u{391}\u{3a3}"), "\u{391}\u{3c2}");
    assert_eq!(capitalize("\u{3a3}"), "\u{3a3}");
    assert_eq!(capitalize("\u{130}STANBUL"), "\u{130}stanbul");
    assert_eq!(capitalize("\u{149} x"), "\u{2bc}N x");
    assert_eq!(capitalize("\u{1fb3}\u{3a3}'"), "\u{1fbc}\u{3c2}'");
    assert_eq!(capitalize("a\u{3a3}b"), "A\u{3c3}b");
}
