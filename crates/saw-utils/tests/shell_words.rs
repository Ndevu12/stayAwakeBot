//! Command lines split, quote and decode as Python's `shlex` and `unicode_escape` do.

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::encodings::unicode_escape::{EscapeError, decode};
use saw_utils::shell_words::{SplitError, Splitting, quote, split};

const SHELL: Splitting = Splitting { operators: true, comments: true };

fn words(text: &str) -> Vec<String> {
    split(text, SHELL).unwrap_or_default().iter().map(SurrogateText::with_surrogates_replaced).collect()
}

fn texts(words: &[&str]) -> Vec<SurrogateText> {
    words.iter().map(|word| SurrogateText::from(*word)).collect()
}

fn quoted(text: &str) -> String {
    quote(text).with_surrogates_replaced()
}

#[test]
fn operators_quotes_escapes_and_comments_split_as_shlex_splits_them() {
    assert_eq!(words("a|b&&c;d"), ["a", "|", "b", "&&", "c", ";", "d"]);
    assert_eq!(words("x'y z'\"q\\\"r\" # c\nnext"), ["xy zq\"r", "next"]);
    assert_eq!(words("''"), [""]);
    assert_eq!(words("a\\ b \\$"), ["a b", "$"]);
    assert_eq!(words("echo 'it''s' \"a\\b\""), ["echo", "its", "a\\b"]);
    assert_eq!(words("a>|b <(c)"), ["a", ">|", "b", "<(", "c", ")"]);
    assert_eq!(words("a#b c"), ["a"]);
    assert_eq!(words("|& ;;"), ["|&", ";;"]);
    assert_eq!(split("a|b #c", Splitting { operators: false, comments: false }), Ok(texts(&["a|b", "#c"])));
}

#[test]
fn an_open_quote_or_a_trailing_escape_does_not_split() {
    assert_eq!(split("'open", SHELL), Err(SplitError::NoClosingQuotation));
    assert_eq!(split("end\\", SHELL), Err(SplitError::NoEscapedCharacter));
}

#[test]
fn text_is_quoted_only_when_a_character_is_not_safe() {
    assert_eq!(quoted(""), "''");
    assert_eq!(quoted("abc"), "abc");
    assert_eq!(quoted("a b"), "'a b'");
    assert_eq!(quoted("it's"), "'it'\"'\"'s'");
    assert_eq!(quoted("é"), "'é'");
}

#[test]
fn backslash_escapes_decode_as_unicode_escape_decodes_them() {
    assert_eq!(decode("\\x63url"), Ok(SurrogateText::from("curl")));
    assert_eq!(decode("\\N{latin small letter c}"), Ok(SurrogateText::from("c")));
    assert_eq!(decode("a\\qb"), Ok(SurrogateText::from("a\\qb")));
    assert_eq!(decode("\\101\\7777"), Ok(SurrogateText::from("A\u{1ff}7")));
    assert_eq!(decode("\\u00e9\u{30a2}\\\u{30a2}"), Ok(SurrogateText::from("é\u{30a2}\\u30a2")));
    assert_eq!(decode("\\x6"), Err(EscapeError::Truncated));
    assert_eq!(decode("tail\\"), Err(EscapeError::TrailingBackslash));
}
