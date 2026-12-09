//! Builds a document's node graph from events as main's composer does: an alias is the node its
//! anchor names, shared and never copied.

use std::collections::HashMap;

use saw_model::data_value::python_text_repr;

use super::error::{Mark, YamlError};
use super::parser::{Event, EventKind, Parser};
use super::resolver::{DEFAULT_MAPPING_TAG, DEFAULT_SEQUENCE_TAG, resolve_scalar};
use super::scanner::Scanned;
use super::nodes::{Node, NodeId, NodeValue};
use saw_model::python_text::exception::PythonException;

/// The deepest nesting read, the depth at which main's composer runs out of Python's recursion limit.
pub const MAX_NESTING: usize = 493;

/// A collection being composed: its node, and for a mapping the key waiting for its value.
enum Open {
    Sequence(NodeId),
    Mapping(NodeId, Option<NodeId>),
}

/// The composer's state: the parser, the anchors of the document and every node composed.
pub struct Composer {
    parser: Parser,
    anchors: HashMap<String, NodeId>,
    pub nodes: Vec<Node>,
}

impl Composer {
    /// Start composing. Takes the parser. Returns the composer.
    pub fn new(parser: Parser) -> Composer {
        Composer { parser, anchors: HashMap::new(), nodes: Vec::new() }
    }

    /// Return every character of the text, for writing errors. Returns them.
    pub fn source(&self) -> &[char] {
        self.parser.source()
    }

    /// Compose the stream's one document, refusing a second. Returns its root, or None for an
    /// empty stream.
    pub fn single_document(&mut self) -> Scanned<Option<NodeId>> {
        self.parser.get_event()?;
        let document = if self.next_is_stream_end()? { None } else { Some(self.compose_document()?) };
        if !self.next_is_stream_end()? {
            let start = self.parser.get_event()?.map_or(Mark { index: 0, line: 0, column: 0 }, |event| event.start);
            let first = document.map_or(start, |root| self.nodes[root].start);
            return Err(YamlError::marked(self.source(), Some("expected a single document in the stream"), Some(first), "but found another document", start));
        }
        self.parser.get_event()?;
        Ok(document)
    }

    /// Compose the stream's next document. Returns its root, or None at the stream end.
    pub fn next_document(&mut self) -> Scanned<Option<NodeId>> {
        if matches!(self.parser.peek_event()?, Some(Event { kind: EventKind::StreamStart, .. })) {
            self.parser.get_event()?;
        }
        if self.next_is_stream_end()? {
            return Ok(None);
        }
        self.compose_document().map(Some)
    }

    fn next_is_stream_end(&mut self) -> Scanned<bool> {
        Ok(matches!(self.parser.peek_event()?, None | Some(Event { kind: EventKind::StreamEnd, .. })))
    }

    fn compose_document(&mut self) -> Scanned<NodeId> {
        self.parser.get_event()?;
        let root = self.compose_node()?;
        self.parser.get_event()?;
        self.anchors.clear();
        Ok(root)
    }

    fn compose_node(&mut self) -> Scanned<NodeId> {
        let mut open: Vec<Open> = Vec::new();
        loop {
            if let Some(closed) = self.close_finished(&mut open)? {
                return Ok(closed);
            }
            let Some(event) = self.parser.get_event()? else {
                return Err(YamlError::marked(self.source(), None, None, "found no event", Mark { index: 0, line: 0, column: 0 }));
            };
            let anchor = match &event.kind {
                EventKind::Alias(name) => match self.anchors.get(name) {
                    Some(node) => {
                        if let Some(done) = self.attach(&mut open, *node) {
                            return Ok(done);
                        }
                        continue;
                    }
                    None => return Err(self.error(None, None, &format!("found undefined alias {}", python_text_repr(name)), event.start)),
                },
                EventKind::Scalar { anchor, .. } | EventKind::SequenceStart { anchor, .. } | EventKind::MappingStart { anchor, .. } => anchor.clone(),
                _ => None,
            };
            if let Some(first) = anchor.as_ref().and_then(|name| self.anchors.get(name)) {
                let context = format!("found duplicate anchor {}; first occurrence", python_text_repr(anchor.as_deref().unwrap_or_default()));
                return Err(self.error(Some(&context), Some(self.nodes[*first].start), "second occurrence", event.start));
            }
            let (tag, value, collection) = match event.kind {
                EventKind::Scalar { tag, implicit, value, .. } => {
                    let tag = match tag.filter(|tag| tag != "!") {
                        Some(tag) => tag,
                        None => resolve_scalar(&value, implicit).to_string(),
                    };
                    (tag, NodeValue::Scalar(value), false)
                }
                EventKind::SequenceStart { tag, .. } => (tag.filter(|tag| tag != "!").unwrap_or_else(|| DEFAULT_SEQUENCE_TAG.to_string()), NodeValue::Sequence(Vec::new()), true),
                EventKind::MappingStart { tag, .. } => (tag.filter(|tag| tag != "!").unwrap_or_else(|| DEFAULT_MAPPING_TAG.to_string()), NodeValue::Mapping(Vec::new()), true),
                _ => return Err(self.error(None, None, "found no node", event.start)),
            };
            let node = self.nodes.len();
            let is_mapping = matches!(value, NodeValue::Mapping(_));
            self.nodes.push(Node { tag, value, start: event.start });
            if let Some(name) = anchor {
                self.anchors.insert(name, node);
            }
            if !collection {
                if let Some(done) = self.attach(&mut open, node) {
                    return Ok(done);
                }
            } else if open.len() >= MAX_NESTING {
                return Err(YamlError::python(PythonException::RecursionError, "maximum recursion depth exceeded".to_string()));
            } else {
                open.push(if is_mapping { Open::Mapping(node, None) } else { Open::Sequence(node) });
            }
        }
    }

    /// Close the innermost collection when its end event is next, and every one it completes.
    /// Takes the open collections. Returns the root when the outermost one closes.
    fn close_finished(&mut self, open: &mut Vec<Open>) -> Scanned<Option<NodeId>> {
        loop {
            let ends = match open.last() {
                Some(Open::Sequence(_)) => matches!(self.parser.peek_event()?, Some(Event { kind: EventKind::SequenceEnd, .. })),
                Some(Open::Mapping(_, None)) => matches!(self.parser.peek_event()?, Some(Event { kind: EventKind::MappingEnd, .. })),
                _ => false,
            };
            if !ends {
                return Ok(None);
            }
            self.parser.get_event()?;
            let node = match open.pop() {
                Some(Open::Sequence(node) | Open::Mapping(node, _)) => node,
                None => return Ok(None),
            };
            if let Some(done) = self.attach(open, node) {
                return Ok(Some(done));
            }
        }
    }

    /// Add a finished node to the collection it belongs in. Takes the open collections and the
    /// node. Returns the node when it is the root.
    fn attach(&mut self, open: &mut [Open], node: NodeId) -> Option<NodeId> {
        match open.last_mut() {
            None => Some(node),
            Some(Open::Sequence(parent)) => {
                if let NodeValue::Sequence(items) = &mut self.nodes[*parent].value {
                    items.push(node);
                }
                None
            }
            Some(Open::Mapping(parent, waiting)) => {
                match waiting.take() {
                    None => *waiting = Some(node),
                    Some(key) => {
                        if let NodeValue::Mapping(pairs) = &mut self.nodes[*parent].value {
                            pairs.push((key, node));
                        }
                    }
                }
                None
            }
        }
    }

    fn error(&self, context: Option<&str>, context_mark: Option<Mark>, problem: &str, problem_mark: Mark) -> YamlError {
        YamlError::marked(self.source(), context, context_mark, problem, problem_mark)
    }
}
