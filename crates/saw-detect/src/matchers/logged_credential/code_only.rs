//! Gives the code of a source text: a copy of the same length with each comment and the text of
//! each string literal blanked, the expression of each interpolation kept.

const NESTING_LIMIT: usize = 32;

/// How a language writes a comment: the marker of a line comment, and the markers of a block one.
pub struct CommentSyntax {
    pub line: Option<String>,
    pub block: Option<(String, String)>,
}

/// Gives a source text with each comment, the text of each string literal and the braces of each
/// interpolation blanked to spaces, its line breaks and its length kept.
pub fn code_only(text: &str, comments: &CommentSyntax) -> String {
    let mut blanking = Blanking { text, comments, code: String::with_capacity(text.len()) };
    blanking.copy_code(0, 0, false);
    blanking.code
}

/// A source text and the code copied from it until now.
struct Blanking<'t> {
    text: &'t str,
    comments: &'t CommentSyntax,
    code: String,
}

impl Blanking<'_> {
    /// Copies code from a place to the end, or to the brace that closes an interpolation nested as
    /// deep as given, reading comments outside interpolations only. Gives the place of that brace.
    fn copy_code(&mut self, mut at: usize, nesting: usize, formatted: bool) -> usize {
        let (text, comments) = (self.text, self.comments);
        if nesting > NESTING_LIMIT {
            return self.copy(at, text.len());
        }
        let mut depth = 0usize;
        while at < text.len() {
            let rest = &text[at..];
            if nesting == 0 && comments.line.as_deref().is_some_and(|marker| rest.starts_with(marker)) {
                at = self.blank(at, rest.find('\n').map_or(text.len(), |end| at + end));
                continue;
            }
            if let Some((opens, closes)) = comments.block.as_ref().filter(|(opens, _)| nesting == 0 && rest.starts_with(opens.as_str())) {
                let end = rest[opens.len()..].find(closes.as_str()).map_or(text.len(), |end| at + opens.len() + end + closes.len());
                at = self.blank(at, end);
                continue;
            }
            match rest.as_bytes()[0] {
                b'"' | b'\'' | b'`' => {
                    at = self.copy_string(at, nesting);
                    continue;
                }
                b'(' | b'[' | b'{' => depth += 1,
                b'}' if nesting > 0 && depth == 0 => return at,
                b':' if formatted && depth == 0 => return self.blank_format_spec(at, nesting),
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                _ => {}
            }
            at = self.copy(at, at + width_at(text, at));
        }
        at
    }

    /// Blanks the format spec of a formatted string's interpolation, keeping the expressions of the
    /// interpolations nested in it. Gives the place of the brace that closes it.
    fn blank_format_spec(&mut self, mut at: usize, nesting: usize) -> usize {
        let bytes = self.text.as_bytes();
        while at < bytes.len() && bytes[at] != b'}' && bytes[at] != b'\n' {
            if bytes[at] == b'{' {
                at = self.blank(at, at + 1);
                at = self.copy_code(at, nesting + 1, true);
                at = self.blank_closing_brace(at);
            } else {
                at = self.blank(at, at + width_at(self.text, at));
            }
        }
        at
    }

    /// Copies a string literal's quotes and the expressions of its interpolations, blanking its
    /// text. Gives where reading goes on.
    fn copy_string(&mut self, start: usize, nesting: usize) -> usize {
        let (text, bytes) = (self.text, self.text.as_bytes());
        let quote = bytes[start];
        let triple = quote != b'`' && bytes.get(start + 1) == Some(&quote) && bytes.get(start + 2) == Some(&quote);
        let interpolates = quote == b'`' || is_formatted_string(bytes, start);
        let quotes = if triple { 3 } else { 1 };
        let mut at = self.copy(start, start + quotes);
        while at < bytes.len() {
            let character = bytes[at];
            if character == b'\\' {
                at = self.blank(at, at + 1 + if at + 1 < bytes.len() { width_at(text, at + 1) } else { 0 });
            } else if character == quote && (!triple || bytes.get(at + 1..at + 3) == Some(&[quote, quote][..])) {
                return self.copy(at, at + quotes);
            } else if character == b'\n' && !triple && quote != b'`' {
                return at;
            } else if interpolates && opens_interpolation(bytes, at, quote) {
                at = self.blank(at, at + if quote == b'`' { 2 } else { 1 });
                at = self.copy_code(at, nesting + 1, quote != b'`');
                at = self.blank_closing_brace(at);
            } else if interpolates && quote != b'`' && character == b'{' {
                at = self.blank(at, at + 2);
            } else {
                at = self.blank(at, at + width_at(text, at));
            }
        }
        at
    }

    /// Blanks the brace that closes an interpolation, when one stands at a place. Gives where next.
    fn blank_closing_brace(&mut self, at: usize) -> usize {
        match self.text.as_bytes().get(at) {
            Some(b'}') => self.blank(at, at + 1),
            _ => at,
        }
    }

    /// Copies the text between two places unchanged. Gives the second place.
    fn copy(&mut self, from: usize, to: usize) -> usize {
        self.code.push_str(&self.text[from..to]);
        to
    }

    /// Copies the text between two places as spaces, each line break kept. Gives the second place.
    fn blank(&mut self, from: usize, to: usize) -> usize {
        for character in self.text[from..to].chars() {
            match character {
                '\n' => self.code.push('\n'),
                _ => self.code.extend(std::iter::repeat_n(' ', character.len_utf8())),
            }
        }
        to
    }
}

/// Gives the width in bytes of the character at a place.
fn width_at(text: &str, at: usize) -> usize {
    text[at..].chars().next().map_or(1, char::len_utf8)
}

/// Tells whether a quote opens a Python formatted string, an `f` prefix before it.
fn is_formatted_string(bytes: &[u8], quote_at: usize) -> bool {
    let before = |back: usize| quote_at.checked_sub(back).map(|at| bytes[at]);
    let prefixed = |at: usize| matches!(before(at), Some(b'f' | b'F'));
    let word_before = |at: usize| before(at).is_some_and(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || !byte.is_ascii());
    (prefixed(1) && !word_before(2)) || (prefixed(1) && matches!(before(2), Some(b'r' | b'R')) && !word_before(3))
        || (matches!(before(1), Some(b'r' | b'R')) && prefixed(2) && !word_before(3))
}

/// Tells whether an interpolation opens at a place in a string.
fn opens_interpolation(bytes: &[u8], at: usize, quote: u8) -> bool {
    match quote {
        b'`' => bytes[at] == b'$' && bytes.get(at + 1) == Some(&b'{'),
        _ => bytes[at] == b'{' && bytes.get(at + 1) != Some(&b'{'),
    }
}
