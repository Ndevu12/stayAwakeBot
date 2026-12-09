//! Parses the stream's documents and the directives before each.

use saw_model::data_value::python_text_repr;

use super::super::scanner::Scanned;
use super::super::tokens::{DirectiveValue, TokenKind};
use super::{DEFAULT_TAG_HANDLES, Event, EventKind, Parser, State, empty_scalar};

impl Parser {
    pub(super) fn parse_implicit_document_start(&mut self) -> Scanned<Event> {
        if self.check(&["<directive>", "<document start>", "<stream end>"])? {
            return self.parse_document_start();
        }
        self.tag_handles = DEFAULT_TAG_HANDLES.iter().map(|(handle, prefix)| (handle.to_string(), prefix.to_string())).collect();
        let mark = self.token()?.start;
        self.states.push(State::DocumentEnd);
        self.state = Some(State::BlockNode);
        Ok(Event { kind: EventKind::DocumentStart, start: mark, end: mark })
    }

    pub(super) fn parse_document_start(&mut self) -> Scanned<Event> {
        while self.check(&["<document end>"])? {
            self.take_token()?;
        }
        if self.check(&["<stream end>"])? {
            let token = self.take_token()?;
            self.state = None;
            return Ok(Event { kind: EventKind::StreamEnd, start: token.start, end: token.end });
        }
        let start = self.token()?.start;
        self.process_directives()?;
        if !self.check(&["<document start>"])? {
            let token = self.token()?;
            let (problem, mark) = (format!("expected '<document start>', but found '{}'", token.id()), token.start);
            return Err(self.error(None, None, &problem, mark));
        }
        let token = self.take_token()?;
        self.states.push(State::DocumentEnd);
        self.state = Some(State::DocumentContent);
        Ok(Event { kind: EventKind::DocumentStart, start, end: token.end })
    }

    pub(super) fn parse_document_end(&mut self) -> Scanned<Event> {
        let start = self.token()?.start;
        let mut end = start;
        if self.check(&["<document end>"])? {
            end = self.take_token()?.end;
        }
        self.state = Some(State::DocumentStart);
        Ok(Event { kind: EventKind::DocumentEnd, start, end })
    }

    pub(super) fn parse_document_content(&mut self) -> Scanned<Event> {
        if self.check(&["<directive>", "<document start>", "<document end>", "<stream end>"])? {
            let mark = self.token()?.start;
            self.pop_state();
            return Ok(empty_scalar(mark));
        }
        self.parse_node(true, false)
    }

    fn process_directives(&mut self) -> Scanned<()> {
        let mut version_seen = false;
        self.tag_handles.clear();
        while self.check(&["<directive>"])? {
            let token = self.take_token()?;
            let TokenKind::Directive { name, value } = token.kind else { continue };
            match (name.as_str(), value) {
                ("YAML", DirectiveValue::Version { major_is_one }) => {
                    if version_seen {
                        return Err(self.error(None, None, "found duplicate YAML directive", token.start));
                    }
                    if !major_is_one {
                        return Err(self.error(None, None, "found incompatible YAML document (version 1.* is required)", token.start));
                    }
                    version_seen = true;
                }
                ("TAG", DirectiveValue::Tag { handle, prefix }) => {
                    if self.tag_handles.iter().any(|(known, _)| *known == handle) {
                        return Err(self.error(None, None, &format!("duplicate tag handle {}", python_text_repr(&handle)), token.start));
                    }
                    self.tag_handles.push((handle, prefix));
                }
                _ => {}
            }
        }
        for (handle, prefix) in DEFAULT_TAG_HANDLES {
            if !self.tag_handles.iter().any(|(known, _)| known == handle) {
                self.tag_handles.push((handle.to_string(), prefix.to_string()));
            }
        }
        Ok(())
    }
}
