//! Chooses the token that starts at the position, and skips what lies between tokens.

use super::super::error::quoted;
use super::super::reader::{is_blank_or_end, is_break_or_end};
use super::super::tokens::{Token, TokenKind};
use super::{Scanned, Scanner};

impl Scanner {
    pub(super) fn fetch_more_tokens(&mut self) -> Scanned<()> {
        self.scan_to_next_token();
        self.stale_possible_simple_keys()?;
        self.unwind_indent(self.reader.column() as isize);
        let ch = self.reader.peek(0);
        let column_zero = self.reader.column() == 0;
        let blank_after = is_blank_or_end(self.reader.peek(1));
        match ch {
            '\0' => self.fetch_stream_end(),
            '%' if column_zero => self.fetch_directive(),
            '-' if column_zero && self.document_indicator("---") => self.fetch_document_indicator(TokenKind::DocumentStart),
            '.' if column_zero && self.document_indicator("...") => self.fetch_document_indicator(TokenKind::DocumentEnd),
            '[' => self.fetch_flow_collection_start(TokenKind::FlowSequenceStart),
            '{' => self.fetch_flow_collection_start(TokenKind::FlowMappingStart),
            ']' => self.fetch_flow_collection_end(TokenKind::FlowSequenceEnd),
            '}' => self.fetch_flow_collection_end(TokenKind::FlowMappingEnd),
            ',' => self.fetch_flow_entry(),
            '-' if blank_after => self.fetch_block_entry(),
            '?' if self.flow_level != 0 || blank_after => self.fetch_key(),
            ':' if self.flow_level != 0 || blank_after => self.fetch_value(),
            '*' => self.fetch_anchor_or_alias(true),
            '&' => self.fetch_anchor_or_alias(false),
            '!' => self.fetch_tag(),
            '|' if self.flow_level == 0 => self.fetch_block_scalar(false),
            '>' if self.flow_level == 0 => self.fetch_block_scalar(true),
            '\'' => self.fetch_flow_scalar(false),
            '"' => self.fetch_flow_scalar(true),
            _ if self.check_plain() => self.fetch_plain(),
            _ => Err(self.error(
                Some("while scanning for the next token"),
                None,
                &format!("found character {} that cannot start any token", quoted(ch)),
                self.reader.mark(),
            )),
        }
    }

    fn document_indicator(&self, indicator: &str) -> bool {
        self.reader.starts_with(indicator) && is_blank_or_end(self.reader.peek(3))
    }

    fn check_plain(&self) -> bool {
        let ch = self.reader.peek(0);
        let indicator = is_blank_or_end(ch) || "-?:,[]{}#&*!|>'\"%@`".contains(ch);
        !indicator || (!is_blank_or_end(self.reader.peek(1)) && (ch == '-' || (self.flow_level == 0 && (ch == '?' || ch == ':'))))
    }

    /// Take one character for a token. Takes what the token is.
    pub(super) fn push_single(&mut self, kind: TokenKind) {
        let start = self.reader.mark();
        self.reader.forward(1);
        self.tokens.push_back(Token::new(kind, start, self.reader.mark()));
    }

    /// Skip spaces, comments and line breaks up to the next token, and a byte order mark at the start.
    pub(super) fn scan_to_next_token(&mut self) {
        if self.reader.index() == 0 && self.reader.peek(0) == '\u{FEFF}' {
            self.reader.forward(1);
        }
        loop {
            while self.reader.peek(0) == ' ' {
                self.reader.forward(1);
            }
            if self.reader.peek(0) == '#' {
                while !is_break_or_end(self.reader.peek(0)) {
                    self.reader.forward(1);
                }
            }
            if self.scan_line_break().is_empty() {
                return;
            }
            if self.flow_level == 0 {
                self.allow_simple_key = true;
            }
        }
    }

    /// Take a line break. Returns it as main's scanner keeps it: '\n', a line or paragraph
    /// separator, or nothing when no break is at the position.
    pub(super) fn scan_line_break(&mut self) -> String {
        match self.reader.peek(0) {
            '\r' | '\n' | '\u{85}' => {
                let length = if self.reader.starts_with("\r\n") { 2 } else { 1 };
                self.reader.forward(length);
                "\n".to_string()
            }
            ch @ ('\u{2028}' | '\u{2029}') => {
                self.reader.forward(1);
                ch.to_string()
            }
            _ => String::new(),
        }
    }
}
