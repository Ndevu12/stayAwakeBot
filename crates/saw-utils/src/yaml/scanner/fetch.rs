//! Fetches the indicator tokens: collections, entries, keys, values, anchors, tags and scalars.

use super::super::tokens::{Token, TokenKind};
use super::{Scanned, Scanner};

impl Scanner {
    pub(super) fn fetch_stream_end(&mut self) -> Scanned<()> {
        self.unwind_indent(-1);
        self.remove_possible_simple_key()?;
        self.allow_simple_key = false;
        self.possible_simple_keys.clear();
        let mark = self.reader.mark();
        self.tokens.push_back(Token::new(TokenKind::StreamEnd, mark, mark));
        self.done = true;
        Ok(())
    }

    pub(super) fn fetch_directive(&mut self) -> Scanned<()> {
        self.unwind_indent(-1);
        self.remove_possible_simple_key()?;
        self.allow_simple_key = false;
        let token = self.scan_directive()?;
        self.tokens.push_back(token);
        Ok(())
    }

    pub(super) fn fetch_document_indicator(&mut self, kind: TokenKind) -> Scanned<()> {
        self.unwind_indent(-1);
        self.remove_possible_simple_key()?;
        self.allow_simple_key = false;
        let start = self.reader.mark();
        self.reader.forward(3);
        self.tokens.push_back(Token::new(kind, start, self.reader.mark()));
        Ok(())
    }

    pub(super) fn fetch_flow_collection_start(&mut self, kind: TokenKind) -> Scanned<()> {
        self.save_possible_simple_key()?;
        self.flow_level += 1;
        self.allow_simple_key = true;
        self.push_single(kind);
        Ok(())
    }

    pub(super) fn fetch_flow_collection_end(&mut self, kind: TokenKind) -> Scanned<()> {
        self.remove_possible_simple_key()?;
        self.flow_level = self.flow_level.saturating_sub(1);
        self.allow_simple_key = false;
        self.push_single(kind);
        Ok(())
    }

    pub(super) fn fetch_flow_entry(&mut self) -> Scanned<()> {
        self.allow_simple_key = true;
        self.remove_possible_simple_key()?;
        self.push_single(TokenKind::FlowEntry);
        Ok(())
    }

    pub(super) fn fetch_block_entry(&mut self) -> Scanned<()> {
        if self.flow_level == 0 {
            if !self.allow_simple_key {
                return Err(self.error(None, None, "sequence entries are not allowed here", self.reader.mark()));
            }
            if self.add_indent(self.reader.column()) {
                let mark = self.reader.mark();
                self.tokens.push_back(Token::new(TokenKind::BlockSequenceStart, mark, mark));
            }
        }
        self.allow_simple_key = true;
        self.remove_possible_simple_key()?;
        self.push_single(TokenKind::BlockEntry);
        Ok(())
    }

    pub(super) fn fetch_key(&mut self) -> Scanned<()> {
        if self.flow_level == 0 {
            if !self.allow_simple_key {
                return Err(self.error(None, None, "mapping keys are not allowed here", self.reader.mark()));
            }
            if self.add_indent(self.reader.column()) {
                let mark = self.reader.mark();
                self.tokens.push_back(Token::new(TokenKind::BlockMappingStart, mark, mark));
            }
        }
        self.allow_simple_key = self.flow_level == 0;
        self.remove_possible_simple_key()?;
        self.push_single(TokenKind::Key);
        Ok(())
    }

    pub(super) fn fetch_value(&mut self) -> Scanned<()> {
        if let Some(position) = self.possible_simple_keys.iter().position(|(level, _)| *level == self.flow_level) {
            let (_, key) = self.possible_simple_keys.remove(position);
            self.insert_token(key.token_number, Token::new(TokenKind::Key, key.mark, key.mark));
            if self.flow_level == 0 && self.add_indent(key.column) {
                self.insert_token(key.token_number, Token::new(TokenKind::BlockMappingStart, key.mark, key.mark));
            }
            self.allow_simple_key = false;
        } else {
            if self.flow_level == 0 {
                if !self.allow_simple_key {
                    return Err(self.error(None, None, "mapping values are not allowed here", self.reader.mark()));
                }
                if self.add_indent(self.reader.column()) {
                    let mark = self.reader.mark();
                    self.tokens.push_back(Token::new(TokenKind::BlockMappingStart, mark, mark));
                }
            }
            self.allow_simple_key = self.flow_level == 0;
            self.remove_possible_simple_key()?;
        }
        self.push_single(TokenKind::Value);
        Ok(())
    }

    pub(super) fn fetch_anchor_or_alias(&mut self, alias: bool) -> Scanned<()> {
        self.save_possible_simple_key()?;
        self.allow_simple_key = false;
        let token = self.scan_anchor(alias)?;
        self.tokens.push_back(token);
        Ok(())
    }

    pub(super) fn fetch_tag(&mut self) -> Scanned<()> {
        self.save_possible_simple_key()?;
        self.allow_simple_key = false;
        let token = self.scan_tag()?;
        self.tokens.push_back(token);
        Ok(())
    }

    pub(super) fn fetch_block_scalar(&mut self, folded: bool) -> Scanned<()> {
        self.allow_simple_key = true;
        self.remove_possible_simple_key()?;
        let token = self.scan_block_scalar(folded)?;
        self.tokens.push_back(token);
        Ok(())
    }

    pub(super) fn fetch_flow_scalar(&mut self, double: bool) -> Scanned<()> {
        self.save_possible_simple_key()?;
        self.allow_simple_key = false;
        let token = self.scan_flow_scalar(double)?;
        self.tokens.push_back(token);
        Ok(())
    }

    pub(super) fn fetch_plain(&mut self) -> Scanned<()> {
        self.save_possible_simple_key()?;
        self.allow_simple_key = false;
        let token = self.scan_plain();
        self.tokens.push_back(token);
        Ok(())
    }
}
