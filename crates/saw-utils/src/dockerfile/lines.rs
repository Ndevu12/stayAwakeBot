//! The physical lines of a Dockerfile joined into the logical lines instructions are written on:
//! parser directives first, then comments, continuations and heredoc bodies.

use super::directives::{ParserDirective, directive_in, escape_character};
use super::notes::{ReadNote, ReadProblem};

/// Holds one comment line: its text after `#`, trimmed, and its line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comment {
    pub text: String,
    pub line: usize,
}

/// Holds one instruction's text with its continuations joined, and the lines it spans.
pub(crate) struct LogicalLine {
    pub text: String,
    pub line: usize,
    pub end_line: usize,
}

/// Holds a heredoc body as read, the line it starts on and whether its delimiter line came.
pub(crate) struct HeredocLines {
    pub body: String,
    pub line: usize,
    pub terminated: bool,
}

/// Walks the physical lines of a Dockerfile, keeping the comments it passes.
pub(crate) struct LineCursor<'t> {
    lines: Vec<&'t str>,
    next: usize,
    escape: char,
    pub comments: Vec<Comment>,
}

impl<'t> LineCursor<'t> {
    /// Starts a walk over a Dockerfile's text, a leading byte order mark dropped.
    pub fn new(text: &'t str) -> LineCursor<'t> {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut lines: Vec<&str> = text.split('\n').map(|line| line.trim_end_matches('\r')).collect();
        if text.ends_with('\n') {
            lines.pop();
        }
        LineCursor { lines, next: 0, escape: '\\', comments: Vec::new() }
    }

    /// Gives the escape character the directives set, backslash by default.
    pub fn escape(&self) -> char {
        self.escape
    }

    /// Reads the parser directives at the top of the file and applies `escape`.
    pub fn read_directives(&mut self, notes: &mut Vec<ReadNote>) -> Vec<ParserDirective> {
        let mut directives: Vec<ParserDirective> = Vec::new();
        while let Some((name, value)) = self.lines.get(self.next).and_then(|line| directive_in(line)) {
            self.next += 1;
            if directives.iter().any(|directive| directive.name == name) {
                notes.push(ReadNote::at(self.next, ReadProblem::RepeatedDirective(name)));
                continue;
            }
            if name == "escape" {
                match escape_character(&value) {
                    Some(escape) => self.escape = escape,
                    None => notes.push(ReadNote::at(self.next, ReadProblem::UnknownEscapeCharacter(value.clone()))),
                }
            }
            directives.push(ParserDirective { name, value, line: self.next });
        }
        directives
    }

    /// Reads the next instruction's line, its continuations joined. Gives none at the end.
    pub fn next_logical(&mut self) -> Option<LogicalLine> {
        while let Some(raw) = self.lines.get(self.next).copied() {
            self.next += 1;
            let line = self.next;
            let leading_trimmed = raw.trim_start();
            if self.kept_as_comment(leading_trimmed, line) || leading_trimmed.is_empty() {
                continue;
            }
            let (first, mut continued) = self.without_continuation(leading_trimmed);
            let mut text = first.to_string();
            while continued && let Some(raw) = self.lines.get(self.next).copied() {
                self.next += 1;
                if self.kept_as_comment(raw.trim_start(), self.next) || raw.trim_start().is_empty() {
                    continue;
                }
                let (piece, again) = self.without_continuation(raw);
                text.push_str(piece);
                continued = again;
            }
            return Some(LogicalLine { text, line, end_line: self.next });
        }
        None
    }

    /// Reads a heredoc body up to the line holding only its delimiter, leading tabs dropped first
    /// when `strips_tabs` is set.
    pub fn heredoc_body(&mut self, delimiter: &str, strips_tabs: bool) -> HeredocLines {
        let mut body = String::new();
        let line = self.next + 1;
        while let Some(raw) = self.lines.get(self.next).copied() {
            self.next += 1;
            let candidate = if strips_tabs { raw.trim_start_matches('\t') } else { raw };
            if candidate == delimiter {
                return HeredocLines { body, line, terminated: true };
            }
            body.push_str(raw);
            body.push('\n');
        }
        HeredocLines { body, line, terminated: false }
    }

    /// Gives the line number of the last physical line read.
    pub fn last_line(&self) -> usize {
        self.next
    }

    /// Records a line that starts with `#` among the comments. Gives whether it was one.
    fn kept_as_comment(&mut self, leading_trimmed: &str, line: usize) -> bool {
        let Some(text) = leading_trimmed.strip_prefix('#') else { return false };
        self.comments.push(Comment { text: text.trim().to_string(), line });
        true
    }

    /// Drops a trailing escape character and the blanks after it, an escape doubled at the end
    /// left in place. Gives the text and whether it continues on the next line.
    fn without_continuation<'l>(&self, line: &'l str) -> (&'l str, bool) {
        match line.trim_end_matches([' ', '\t']).strip_suffix(self.escape) {
            Some(text) if !text.ends_with(self.escape) => (text, true),
            _ => (line, false),
        }
    }
}
