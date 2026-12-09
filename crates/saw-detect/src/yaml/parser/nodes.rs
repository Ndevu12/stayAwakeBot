//! Parses one node: an alias, or a scalar or collection start with its anchor and tag.

use saw_model::data_value::python_text_repr;

use super::super::scanner::Scanned;
use saw_model::python_text::surrogate_text::SurrogateText;
use super::super::tokens::TokenKind;
use super::{Event, EventKind, Parser, State};

impl Parser {
    /// Parse a node. Takes whether a block collection may start here and whether a sequence
    /// without indentation may. Returns the node's first event.
    pub(super) fn parse_node(&mut self, block: bool, indentless_sequence: bool) -> Scanned<Event> {
        if self.check(&["<alias>"])? {
            let token = self.take_token()?;
            let TokenKind::Alias(name) = token.kind else { return Err(self.error(None, None, "found no alias", token.start)) };
            self.pop_state();
            return Ok(Event { kind: EventKind::Alias(name), start: token.start, end: token.end });
        }
        let (mut anchor, mut tag_parts, mut start, mut end, mut tag_mark) = (None, None, None, None, None);
        if self.check(&["<anchor>"])? {
            let token = self.take_token()?;
            (start, end) = (Some(token.start), Some(token.end));
            anchor = anchor_name(token.kind);
            if self.check(&["<tag>"])? {
                let token = self.take_token()?;
                (tag_mark, end) = (Some(token.start), Some(token.end));
                tag_parts = tag_of(token.kind);
            }
        } else if self.check(&["<tag>"])? {
            let token = self.take_token()?;
            (start, tag_mark, end) = (Some(token.start), Some(token.start), Some(token.end));
            tag_parts = tag_of(token.kind);
            if self.check(&["<anchor>"])? {
                let token = self.take_token()?;
                end = Some(token.end);
                anchor = anchor_name(token.kind);
            }
        }
        let tag = match tag_parts {
            Some((Some(handle), suffix)) => match self.tag_handles.iter().find(|(known, _)| *known == handle) {
                Some((_, prefix)) => Some(format!("{prefix}{suffix}")),
                None => {
                    let problem = format!("found undefined tag handle {}", python_text_repr(&handle));
                    let mark = tag_mark.unwrap_or(self.token()?.start);
                    return Err(self.error(Some("while parsing a node"), start, &problem, mark));
                }
            },
            Some((None, suffix)) => Some(suffix),
            None => None,
        };
        let (start, mut end) = match start {
            Some(start) => (start, end.unwrap_or(start)),
            None => {
                let mark = self.token()?.start;
                (mark, mark)
            }
        };
        let implicit = tag.is_none() || tag.as_deref() == Some("!");
        if indentless_sequence && self.check(&["-"])? {
            end = self.token()?.end;
            self.state = Some(State::IndentlessSequenceEntry);
            return Ok(Event { kind: EventKind::SequenceStart { anchor, tag }, start, end });
        }
        if self.check(&["<scalar>"])? {
            let token = self.take_token()?;
            let TokenKind::Scalar { value, plain, .. } = token.kind else { return Err(self.error(None, None, "found no scalar", token.start)) };
            let implicit = if (plain && tag.is_none()) || tag.as_deref() == Some("!") {
                (true, false)
            } else {
                (false, tag.is_none())
            };
            self.pop_state();
            return Ok(Event { kind: EventKind::Scalar { anchor, tag, implicit, value }, start, end: token.end });
        }
        let (kind, next) = if self.check(&["["])? {
            end = self.token()?.end;
            (EventKind::SequenceStart { anchor, tag }, State::FlowSequenceFirstEntry)
        } else if self.check(&["{"])? {
            end = self.token()?.end;
            (EventKind::MappingStart { anchor, tag }, State::FlowMappingFirstKey)
        } else if block && self.check(&["<block sequence start>"])? {
            end = self.token()?.start;
            (EventKind::SequenceStart { anchor, tag }, State::BlockSequenceFirstEntry)
        } else if block && self.check(&["<block mapping start>"])? {
            end = self.token()?.start;
            (EventKind::MappingStart { anchor, tag }, State::BlockMappingFirstKey)
        } else if anchor.is_some() || tag.is_some() {
            self.pop_state();
            let kind = EventKind::Scalar { anchor, tag, implicit: (implicit, false), value: SurrogateText::Text(String::new()) };
            return Ok(Event { kind, start, end });
        } else {
            let token = self.token()?;
            let (problem, mark) = (format!("expected the node content, but found '{}'", token.id()), token.start);
            let context = if block { "while parsing a block node" } else { "while parsing a flow node" };
            return Err(self.error(Some(context), Some(start), &problem, mark));
        };
        self.state = Some(next);
        Ok(Event { kind, start, end })
    }
}

fn anchor_name(kind: TokenKind) -> Option<String> {
    match kind {
        TokenKind::Anchor(name) => Some(name),
        _ => None,
    }
}

fn tag_of(kind: TokenKind) -> Option<(Option<String>, String)> {
    match kind {
        TokenKind::Tag { handle, suffix } => Some((handle, suffix)),
        _ => None,
    }
}
