use saw_model::python_text::characters::{decimal_value, is_alnum, is_line_boundary, is_printable, is_space, is_word};

#[test]
fn the_rules_read_characters_as_python_reads_them() {
    assert!(is_space('\x1c') && is_space('\u{3000}') && !is_space('\u{200b}'));
    assert!(is_alnum('\u{00b2}') && !is_alnum('\u{0301}') && !is_alnum('_') && is_word('_'));
    assert_eq!(decimal_value('\u{0663}'), Some(3));
    assert_eq!(decimal_value('\u{00b2}'), None);
    assert!(is_printable(' ') && !is_printable('\u{00a0}') && !is_printable('\n'));
    assert!(is_line_boundary('\u{1e}') && !is_line_boundary('\u{1f}'));
}
