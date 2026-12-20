//! Tests for the text helpers every crate shares: hex, first characters, name characters, command
//! words, compiled patterns, replaced and surrounded text, and listed names.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use saw_utils::characters::{first_characters, is_ascii_name_char};
use saw_utils::data_value::Value;
use saw_utils::encodings::hex::lower_hex;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::{Compiled, Pattern, compiled};
use saw_utils::shell_words::command_words;

static DIGITS: Compiled = LazyLock::new(|| Pattern::new("[0-9]+"));
static BROKEN: Compiled = LazyLock::new(|| Pattern::new("("));

#[test]
fn bytes_are_written_as_two_lower_case_digits_each() {
    assert_eq!(lower_hex(&[0x00, 0x0f, 0xab, 0xff]), "000fabff");
    assert_eq!(lower_hex(&[]), "");
}

#[test]
fn text_is_cut_to_its_first_characters_as_python_slices_it() {
    assert_eq!(first_characters("h\u{e9}llo", 2), "h\u{e9}");
    assert_eq!(first_characters("abc", 10), "abc");
    assert_eq!(first_characters("abc", 0), "");
}

#[test]
fn a_name_holds_ascii_letters_digits_underscores_and_dollars() {
    assert!("aZ9_$".chars().all(is_ascii_name_char));
    assert!(!['-', '.', ' ', '\u{e9}'].into_iter().any(is_ascii_name_char));
}

#[test]
fn a_command_line_splits_by_quoting_and_at_white_space_when_a_quote_is_open() {
    assert_eq!(command_words(r#"sh -c "echo hi""#), ["sh", "-c", "echo hi"]);
    assert_eq!(command_words("run \"open  now"), ["run", "\"open", "now"]);
    assert!(command_words("   ").is_empty());
}

#[test]
fn a_pattern_compiles_once_and_names_why_it_does_not() {
    assert!(compiled(&DIGITS).unwrap().is_match("a1").unwrap());
    assert!(compiled(&BROKEN).is_err());
}

#[test]
fn text_reads_with_lone_surrogates_replaced_and_borrows_when_it_holds_none() {
    let plain = SurrogateText::from("plain");
    assert!(matches!(plain.as_replaced_str(), std::borrow::Cow::Borrowed("plain")));
    let lone = SurrogateText::from_code_points(vec![u32::from('a'), 0xdc80]);
    assert_eq!(lone.as_replaced_str(), "a\u{fffd}");
}

#[test]
fn a_middle_piece_keeps_its_lone_surrogates_between_two_pieces() {
    let middle = SurrogateText::from_code_points(vec![0xdc80]);
    let text = SurrogateText::surrounded("[", &middle, "]");
    assert_eq!(text.code_points(), [u32::from('['), 0xdc80, u32::from(']')]);
}

#[test]
fn a_field_gives_its_names_only_when_each_is_non_empty_text() {
    let names = |items: Vec<Value>| Value::map(vec![(Value::Text("names".into()), Value::list(items))]);
    let read = names(vec![Value::Text("b".into()), Value::Text("a".into())]).listed_names("names");
    assert_eq!(read, Some(BTreeSet::from(["a".to_string(), "b".to_string()])));
    assert_eq!(names(vec![]).listed_names("names"), None);
    assert_eq!(names(vec![Value::Text(String::new())]).listed_names("names"), None);
    assert_eq!(names(vec![Value::Text("a".into())]).listed_names("other"), None);
}
