//! Unicode character names, aliases and derived names look up and decode as Python's `unicode_escape`
//! codec reads them in `\N{…}`.

use saw_utils::encodings::character_names::named;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::encodings::unicode_escape::{EscapeError, decode};

#[test]
fn stored_names_and_aliases_match_without_regard_to_ascii_case() {
    assert_eq!(named("LATIN SMALL LETTER A"), Some('a'));
    assert_eq!(named("latin small letter a"), Some('a'));
    assert_eq!(named("GREEK SMALL LETTER ALPHA"), Some('\u{3B1}'));
    assert_eq!(named("lf"), Some('\n'));
    assert_eq!(named("BYTE ORDER MARK"), Some('\u{FEFF}'));
    assert_eq!(named("CRO\u{DF} MARK"), None);
    assert_eq!(named("CROSS MARK"), Some('\u{274C}'));
}

#[test]
fn spacing_must_be_exact_and_named_sequences_name_nothing() {
    for rejected in ["", "LATIN  SMALL LETTER A", " LATIN SMALL LETTER A", "LATIN SMALL LETTER A ", "HYPHEN MINUS",
                     "LATIN CAPITAL LETTER A WITH MACRON AND GRAVE", "KEYCAP NUMBER SIGN"] {
        assert_eq!(named(rejected), None, "{rejected:?}");
    }
}

#[test]
fn derived_names_take_the_code_point_as_four_or_more_hex_digits_with_no_extra_zero() {
    assert_eq!(named("CJK UNIFIED IDEOGRAPH-4E00"), Some('\u{4E00}'));
    assert_eq!(named("cjk unified ideograph-4e00"), Some('\u{4E00}'));
    assert_eq!(named("CJK UNIFIED IDEOGRAPH-20000"), Some('\u{20000}'));
    assert_eq!(named("TANGUT IDEOGRAPH-17000"), Some('\u{17000}'));
    for rejected in ["CJK UNIFIED IDEOGRAPH-04E00", "CJK UNIFIED IDEOGRAPH-4E0", "CJK UNIFIED IDEOGRAPH-020000",
                     "CJK UNIFIED IDEOGRAPH-+4E00", "CJK UNIFIED IDEOGRAPH-4DC0", "CJK COMPATIBILITY IDEOGRAPH-FA6E",
                     "CJK UNIFIED IDEOGRAPH-"] {
        assert_eq!(named(rejected), None, "{rejected:?}");
    }
}

#[test]
fn hangul_syllables_are_built_from_the_longest_part_that_fits() {
    assert_eq!(named("HANGUL SYLLABLE GA"), Some('\u{AC00}'));
    assert_eq!(named("hangul syllable gags"), Some('\u{AC03}'));
    assert_eq!(named("HANGUL SYLLABLE GGAGG"), Some('\u{AE4E}'));
    assert_eq!(named("HANGUL SYLLABLE HIH"), Some('\u{D7A3}'));
    for rejected in ["HANGUL SYLLABLE", "HANGUL SYLLABLE ", "HANGUL SYLLABLE GAX", "HANGUL SYLLABLE KGA"] {
        assert_eq!(named(rejected), None, "{rejected:?}");
    }
}

#[test]
fn a_named_escape_decodes_to_its_character_or_fails() {
    assert_eq!(decode("\\N{BYTE ORDER MARK}x"), Ok(SurrogateText::from("\u{FEFF}x")));
    assert_eq!(decode("\\N{hangul syllable ga}"), Ok(SurrogateText::from("\u{AC00}")));
    assert_eq!(decode("\\N{NO SUCH NAME}"), Err(EscapeError::NamedCharacter));
    assert_eq!(decode("\\N{}"), Err(EscapeError::NamedCharacter));
    assert_eq!(decode("\\N{LATIN SMALL LETTER A"), Err(EscapeError::NamedCharacter));
}
