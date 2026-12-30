//! Tests for composing and decomposing text by Unicode's canonical normalization.

use saw_utils::characters::{composed_text, decomposed_text};

#[test]
fn a_letter_and_its_mark_compose_and_decompose() {
    assert_eq!(composed_text("e\u{301}"), "\u{e9}");
    assert_eq!(decomposed_text("\u{e9}"), "e\u{301}");
    assert_eq!(composed_text("plain ascii"), "plain ascii");
}

#[test]
fn marks_are_put_in_canonical_order_before_they_compose() {
    assert_eq!(decomposed_text("a\u{301}\u{323}"), "a\u{323}\u{301}");
    assert_eq!(composed_text("a\u{301}\u{323}"), "\u{1ea1}\u{301}");
}

#[test]
fn a_mark_of_the_same_class_between_is_blocked() {
    assert_eq!(composed_text("a\u{30b}\u{301}"), "a\u{30b}\u{301}");
    assert_eq!(composed_text("a\u{30a}\u{301}"), "\u{1fb}");
    assert_eq!(composed_text("a\u{300}\u{301}"), "\u{e0}\u{301}");
}

#[test]
fn characters_kept_out_of_composition_stay_decomposed() {
    assert_eq!(composed_text("\u{958}"), "\u{915}\u{93c}");
    assert_eq!(composed_text("\u{212b}"), "\u{c5}");
}

#[test]
fn hangul_syllables_compose_and_decompose_by_their_arithmetic() {
    assert_eq!(decomposed_text("\u{ac01}"), "\u{1100}\u{1161}\u{11a8}");
    assert_eq!(composed_text("\u{1100}\u{1161}\u{11a8}"), "\u{ac01}");
    assert_eq!(composed_text("\u{1100}\u{1161}"), "\u{ac00}");
}
