//! Horizontal rules.

/// The piece a rule is drawn with unless the caller names another.
pub const LINE: &str = "\u{2500}";

/// Draw a horizontal rule. Takes its width and the piece to repeat, usually `LINE`. Returns it.
pub fn rule(width: usize, piece: &str) -> String {
    piece.repeat(width)
}
