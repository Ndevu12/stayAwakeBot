//! Parses the entries of block and flow collections.

use super::super::scanner::Scanned;
use super::{Event, EventKind, Parser, State, empty_scalar};

impl Parser {
    pub(super) fn run_collection(&mut self, state: State) -> Scanned<Event> {
        match state {
            State::BlockSequenceFirstEntry | State::BlockMappingFirstKey | State::FlowSequenceFirstEntry | State::FlowMappingFirstKey => {
                let token = self.take_token()?;
                self.marks.push(token.start);
                match state {
                    State::BlockSequenceFirstEntry => self.parse_block_sequence_entry(),
                    State::BlockMappingFirstKey => self.parse_block_mapping_key(),
                    State::FlowSequenceFirstEntry => self.parse_flow_sequence_entry(true),
                    _ => self.parse_flow_mapping_key(true),
                }
            }
            State::BlockSequenceEntry => self.parse_block_sequence_entry(),
            State::IndentlessSequenceEntry => self.parse_indentless_sequence_entry(),
            State::BlockMappingKey => self.parse_block_mapping_key(),
            State::BlockMappingValue => self.parse_block_mapping_value(),
            State::FlowSequenceEntry => self.parse_flow_sequence_entry(false),
            State::FlowSequenceEntryMappingKey => self.parse_entry_then_node(&[":", ",", "]"], State::FlowSequenceEntryMappingValue),
            State::FlowSequenceEntryMappingValue => self.parse_value(&[",", "]"], State::FlowSequenceEntryMappingEnd),
            State::FlowSequenceEntryMappingEnd => {
                self.state = Some(State::FlowSequenceEntry);
                let mark = self.token()?.start;
                Ok(Event { kind: EventKind::MappingEnd, start: mark, end: mark })
            }
            State::FlowMappingKey => self.parse_flow_mapping_key(false),
            State::FlowMappingValue => self.parse_value(&[",", "}"], State::FlowMappingKey),
            State::FlowMappingEmptyValue => {
                self.state = Some(State::FlowMappingKey);
                let mark = self.token()?.start;
                Ok(empty_scalar(mark))
            }
            _ => self.parse_node(true, false),
        }
    }

    /// Take an indicator token, then parse the node after it, or an empty scalar when one of the
    /// given tokens follows. Takes those tokens and the state to return to.
    fn parse_entry_then_node(&mut self, empty_before: &[&str], then: State) -> Scanned<Event> {
        let block = matches!(then, State::BlockSequenceEntry | State::IndentlessSequenceEntry | State::BlockMappingKey | State::BlockMappingValue);
        let indentless = matches!(then, State::BlockMappingKey | State::BlockMappingValue);
        let token = self.take_token()?;
        if !self.check(empty_before)? {
            self.states.push(then);
            return self.parse_node(block, indentless);
        }
        self.state = Some(then);
        Ok(empty_scalar(token.end))
    }

    /// Parse a mapping value: after ':', its node or an empty scalar, and with no ':', an empty
    /// scalar. Takes the tokens that leave the value empty and the state to return to.
    fn parse_value(&mut self, empty_before: &[&str], then: State) -> Scanned<Event> {
        if self.check(&[":"])? {
            return self.parse_entry_then_node(empty_before, then);
        }
        self.state = Some(then);
        let mark = self.token()?.start;
        Ok(empty_scalar(mark))
    }

    /// Close a collection at its end token. Takes the event that ends it. Returns the event.
    fn close_collection(&mut self, kind: EventKind) -> Scanned<Event> {
        let token = self.take_token()?;
        self.pop_state();
        self.marks.pop();
        Ok(Event { kind, start: token.start, end: token.end })
    }

    fn expected_error(&mut self, context: &str, expected: &str) -> Scanned<Event> {
        let token = self.token()?;
        let (problem, mark) = (format!("{expected}'{}'", token.id()), token.start);
        let context_mark = self.marks.last().copied();
        Err(self.error(Some(context), context_mark, &problem, mark))
    }

    fn parse_block_sequence_entry(&mut self) -> Scanned<Event> {
        if self.check(&["-"])? {
            return self.parse_entry_then_node(&["-", "<block end>"], State::BlockSequenceEntry);
        }
        if !self.check(&["<block end>"])? {
            return self.expected_error("while parsing a block collection", "expected <block end>, but found ");
        }
        self.close_collection(EventKind::SequenceEnd)
    }

    fn parse_indentless_sequence_entry(&mut self) -> Scanned<Event> {
        if self.check(&["-"])? {
            return self.parse_entry_then_node(&["-", "?", ":", "<block end>"], State::IndentlessSequenceEntry);
        }
        let mark = self.token()?.start;
        self.pop_state();
        Ok(Event { kind: EventKind::SequenceEnd, start: mark, end: mark })
    }

    fn parse_block_mapping_key(&mut self) -> Scanned<Event> {
        if self.check(&["?"])? {
            return self.parse_entry_then_node(&["?", ":", "<block end>"], State::BlockMappingValue);
        }
        if !self.check(&["<block end>"])? {
            return self.expected_error("while parsing a block mapping", "expected <block end>, but found ");
        }
        self.close_collection(EventKind::MappingEnd)
    }

    fn parse_block_mapping_value(&mut self) -> Scanned<Event> {
        self.parse_value(&["?", ":", "<block end>"], State::BlockMappingKey)
    }

    fn parse_flow_sequence_entry(&mut self, first: bool) -> Scanned<Event> {
        if !self.check(&["]"])? {
            if !first {
                if !self.check(&[","])? {
                    return self.expected_error("while parsing a flow sequence", "expected ',' or ']', but got ");
                }
                self.take_token()?;
            }
            if self.check(&["?"])? {
                let token = self.token()?;
                let (start, end) = (token.start, token.end);
                self.state = Some(State::FlowSequenceEntryMappingKey);
                return Ok(Event { kind: EventKind::MappingStart { anchor: None, tag: None }, start, end });
            }
            if !self.check(&["]"])? {
                self.states.push(State::FlowSequenceEntry);
                return self.parse_node(false, false);
            }
        }
        self.close_collection(EventKind::SequenceEnd)
    }

    fn parse_flow_mapping_key(&mut self, first: bool) -> Scanned<Event> {
        if !self.check(&["}"])? {
            if !first {
                if !self.check(&[","])? {
                    return self.expected_error("while parsing a flow mapping", "expected ',' or '}', but got ");
                }
                self.take_token()?;
            }
            if self.check(&["?"])? {
                return self.parse_entry_then_node(&[":", ",", "}"], State::FlowMappingValue);
            }
            if !self.check(&["}"])? {
                self.states.push(State::FlowMappingEmptyValue);
                return self.parse_node(false, false);
            }
        }
        self.close_collection(EventKind::MappingEnd)
    }
}
