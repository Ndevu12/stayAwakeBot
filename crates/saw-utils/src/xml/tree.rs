//! A read document: its nodes in document order, and the steps that walk them.

use std::ops::Range;

use super::namespaces::Namespaces;

/// What a node holds.
pub(super) enum NodeData<'t> {
    Root,
    Element { namespace: Option<usize>, local_name: &'t str, scope: Range<usize> },
    Text(String),
    Comment,
    ProcessingInstruction,
}

/// One node: its parent, its children, what it holds and the range of the text it was read from.
pub(super) struct NodeRecord<'t> {
    pub(super) parent: Option<usize>,
    pub(super) children: Vec<usize>,
    pub(super) data: NodeData<'t>,
    pub(super) range: Range<usize>,
}

/// The kinds of node a document holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeKind {
    Root,
    Element,
    Text,
    Comment,
    ProcessingInstruction,
}

/// A well-formed XML document, read.
pub struct Document<'t> {
    text: &'t str,
    nodes: Vec<NodeRecord<'t>>,
    namespaces: Namespaces<'t>,
}

impl<'t> Document<'t> {
    pub(super) fn new(text: &'t str, nodes: Vec<NodeRecord<'t>>, namespaces: Namespaces<'t>) -> Self {
        Document { text, nodes, namespaces }
    }

    /// Give the node above every other.
    pub fn root(&self) -> Node<'_, 't> {
        Node { document: self, id: 0 }
    }

    /// Give the first element under the root.
    pub fn root_element(&self) -> Node<'_, 't> {
        self.root().children().find(Node::is_element).unwrap_or_else(|| self.root())
    }

    /// Give the line a position in the text is on, counted from one.
    pub fn line_at(&self, offset: usize) -> usize {
        1 + self.text.as_bytes()[..offset.min(self.text.len())].iter().filter(|&&byte| byte == b'\n').count()
    }
}

/// A node of a document.
#[derive(Clone, Copy)]
pub struct Node<'d, 't> {
    document: &'d Document<'t>,
    id: usize,
}

impl<'d, 't> Node<'d, 't> {
    fn record(&self) -> &'d NodeRecord<'t> {
        &self.document.nodes[self.id]
    }

    pub fn kind(&self) -> NodeKind {
        match self.record().data {
            NodeData::Root => NodeKind::Root,
            NodeData::Element { .. } => NodeKind::Element,
            NodeData::Text(_) => NodeKind::Text,
            NodeData::Comment => NodeKind::Comment,
            NodeData::ProcessingInstruction => NodeKind::ProcessingInstruction,
        }
    }

    pub fn is_element(&self) -> bool {
        self.kind() == NodeKind::Element
    }

    pub fn is_text(&self) -> bool {
        self.kind() == NodeKind::Text
    }

    /// Give an element's name without its prefix, empty for any other node.
    pub fn local_name(&self) -> &'t str {
        match self.record().data {
            NodeData::Element { local_name, .. } => local_name,
            _ => "",
        }
    }

    /// Give the URI of an element's namespace. Gives None outside a namespace and for any other
    /// node.
    pub fn namespace(&self) -> Option<&'d str> {
        match self.record().data {
            NodeData::Element { namespace: Some(position), .. } => Some(self.document.namespaces.uri(position)),
            _ => None,
        }
    }

    /// Give a text node's text, its references expanded. Gives None for any other node.
    pub fn text(&self) -> Option<&'d str> {
        match &self.record().data {
            NodeData::Text(text) => Some(text),
            _ => None,
        }
    }

    /// Give the range of the text the node was read from.
    pub fn range(&self) -> Range<usize> {
        self.record().range.clone()
    }

    /// Give the node's children in document order.
    pub fn children(&self) -> impl DoubleEndedIterator<Item = Node<'d, 't>> + use<'d, 't> {
        let document = self.document;
        self.record().children.iter().map(move |&id| Node { document, id })
    }

    /// Give the node and every node under it, in document order.
    pub fn descendants(&self) -> impl Iterator<Item = Node<'d, 't>> + use<'d, 't> {
        let document = self.document;
        let mut pending = vec![self.id];
        std::iter::from_fn(move || {
            let id = pending.pop()?;
            pending.extend(document.nodes[id].children.iter().rev());
            Some(Node { document, id })
        })
    }
}
