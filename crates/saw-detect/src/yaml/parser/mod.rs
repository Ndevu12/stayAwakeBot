//! Turns tokens into events as main's YAML library's parser does: streams, documents and directives.

use super::error::{Mark, YamlError};
use super::scanner::{Scanned, Scanner};
use saw_model::python_text::surrogate_text::SurrogateText;
use super::tokens::Token;

mod collections;
mod documents;
mod nodes;

/// An event and what it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventKind {
    StreamStart,
    StreamEnd,
    DocumentStart,
    DocumentEnd,
    Alias(String),
    Scalar { anchor: Option<String>, tag: Option<String>, implicit: (bool, bool), value: SurrogateText },
    SequenceStart { anchor: Option<String>, tag: Option<String> },
    SequenceEnd,
    MappingStart { anchor: Option<String>, tag: Option<String> },
    MappingEnd,
}

/// An event with the marks where it starts and ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub kind: EventKind,
    pub start: Mark,
    pub end: Mark,
}

/// Where the parser is: the function main's parser would call next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    ImplicitDocumentStart,
    DocumentStart,
    DocumentEnd,
    DocumentContent,
    BlockNode,
    BlockSequenceFirstEntry,
    BlockSequenceEntry,
    IndentlessSequenceEntry,
    BlockMappingFirstKey,
    BlockMappingKey,
    BlockMappingValue,
    FlowSequenceFirstEntry,
    FlowSequenceEntry,
    FlowSequenceEntryMappingKey,
    FlowSequenceEntryMappingValue,
    FlowSequenceEntryMappingEnd,
    FlowMappingFirstKey,
    FlowMappingKey,
    FlowMappingValue,
    FlowMappingEmptyValue,
}

pub(super) const DEFAULT_TAG_HANDLES: [(&str, &str); 2] = [("!", "!"), ("!!", "tag:yaml.org,2002:")];

/// The parser's state: the scanner, the event waiting, the states to return to and the tag handles.
pub struct Parser {
    scanner: Scanner,
    current: Option<Event>,
    started: bool,
    state: Option<State>,
    states: Vec<State>,
    marks: Vec<Mark>,
    tag_handles: Vec<(String, String)>,
}

impl Parser {
    /// Start parsing. Takes the scanner. Returns the parser.
    pub fn new(scanner: Scanner) -> Parser {
        Parser { scanner, current: None, started: false, state: None, states: Vec::new(), marks: Vec::new(), tag_handles: Vec::new() }
    }

    /// Return every character of the text, for writing errors. Returns them.
    pub fn source(&self) -> &[char] {
        self.scanner.source()
    }

    /// Return the next event without taking it. Returns it, or None after the stream end.
    pub fn peek_event(&mut self) -> Scanned<Option<&Event>> {
        if self.current.is_none() {
            self.current = self.next_event()?;
        }
        Ok(self.current.as_ref())
    }

    /// Take the next event. Returns it, or None after the stream end.
    pub fn get_event(&mut self) -> Scanned<Option<Event>> {
        self.peek_event()?;
        Ok(self.current.take())
    }

    fn next_event(&mut self) -> Scanned<Option<Event>> {
        if !self.started {
            self.started = true;
            let token = self.take_token()?;
            self.state = Some(State::ImplicitDocumentStart);
            return Ok(Some(Event { kind: EventKind::StreamStart, start: token.start, end: token.end }));
        }
        let Some(state) = self.state else { return Ok(None) };
        self.run(state).map(Some)
    }

    fn run(&mut self, state: State) -> Scanned<Event> {
        match state {
            State::ImplicitDocumentStart => self.parse_implicit_document_start(),
            State::DocumentStart => self.parse_document_start(),
            State::DocumentEnd => self.parse_document_end(),
            State::DocumentContent => self.parse_document_content(),
            State::BlockNode => self.parse_node(true, false),
            other => self.run_collection(other),
        }
    }

    pub(super) fn error(&self, context: Option<&str>, context_mark: Option<Mark>, problem: &str, problem_mark: Mark) -> YamlError {
        YamlError::marked(self.scanner.source(), context, context_mark, problem, problem_mark)
    }

    /// Return the next token without taking it. Returns it.
    pub(super) fn token(&mut self) -> Scanned<&Token> {
        let end = self.scanner.source().len().saturating_sub(1);
        let fallback = Mark { index: end, line: 0, column: 0 };
        match self.scanner.peek_token()? {
            Some(token) => Ok(token),
            None => Err(YamlError::marked(&[], None, None, "found no token past the end of the stream", fallback)),
        }
    }

    pub(super) fn take_token(&mut self) -> Scanned<Token> {
        self.token()?;
        self.scanner.get_token()?.ok_or_else(|| YamlError::marked(&[], None, None, "found no token", Mark { index: 0, line: 0, column: 0 }))
    }

    /// Tell whether the next token is one of some kinds. Takes their names. Returns the answer.
    pub(super) fn check(&mut self, names: &[&str]) -> Scanned<bool> {
        Ok(names.contains(&self.token()?.id()))
    }

    pub(super) fn pop_state(&mut self) {
        self.state = self.states.pop();
    }
}

/// Build the event for an empty plain scalar. Takes its mark. Returns the event.
fn empty_scalar(mark: Mark) -> Event {
    let kind = EventKind::Scalar { anchor: None, tag: None, implicit: (true, false), value: SurrogateText::Text(String::new()) };
    Event { kind, start: mark, end: mark }
}
