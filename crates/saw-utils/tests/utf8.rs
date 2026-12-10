use saw_utils::encodings::utf8::without_unfinished_character;

#[test]
fn a_character_cut_short_at_the_end_is_held_back() {
    assert_eq!(without_unfinished_character(b"a\xc3"), b"a");
    assert_eq!(without_unfinished_character(b"a\xf0\x90\x80"), b"a");
    assert_eq!(without_unfinished_character(b"a\xc3\xa9"), b"a\xc3\xa9");
}

#[test]
fn bytes_that_can_never_be_a_character_are_kept() {
    assert_eq!(without_unfinished_character(b"a\xff"), b"a\xff");
    assert_eq!(without_unfinished_character(b"a\xe0\x80"), b"a\xe0\x80");
    assert_eq!(without_unfinished_character(b"a\xf4\x90"), b"a\xf4\x90");
}

#[test]
fn the_start_of_an_encoded_surrogate_is_held_back_as_python_holds_it() {
    assert_eq!(without_unfinished_character(b"a\xed\xa0"), b"a");
    assert_eq!(without_unfinished_character(b"a\xed\x9f"), b"a");
    assert_eq!(without_unfinished_character(b"a\xed\xa0\x80"), b"a\xed\xa0\x80");
}
