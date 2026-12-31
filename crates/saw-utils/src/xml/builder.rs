//! Builds the tree from what the grammar reads: nodes in document order, adjacent text joined into
//! one node, namespaces resolved and attributes checked.

use std::ops::Range;

use super::content::TagEnd;
use super::cursor::{malformed, Step};
use super::expansion::LoopGuard;
use super::namespaces::{Namespaces, XMLNS, XMLNS_URI, XML_PREFIX, XML_URI};
use super::tree::{Document, NodeData, NodeRecord};

const MOST_ATTRIBUTES_ON_AN_ELEMENT: usize = u16::MAX as usize;

/// The name of the element whose start tag is being read, and where its tag starts.
#[derive(Clone, Copy)]
pub(super) struct TagName<'t> {
    prefix: &'t str,
    local: &'t str,
    start: usize,
}

/// The tree being built and what reading it needs to know.
pub(super) struct Builder<'t> {
    pub(super) text: &'t str,
    nodes: Vec<NodeRecord<'t>>,
    namespaces: Namespaces<'t>,
    namespace_start: usize,
    attributes: Vec<(&'t str, &'t str)>,
    attribute_total: usize,
    parent_prefixes: Vec<&'t str>,
    pub(super) entities: Vec<(&'t str, Range<usize>)>,
    open_text: Option<usize>,
    parent: usize,
    pub(super) tag: Option<TagName<'t>>,
    pub(super) guard: LoopGuard,
}

impl<'t> Builder<'t> {
    /// Start a tree for a text.
    pub(super) fn new(text: &'t str) -> Self {
        let root = NodeRecord { parent: None, children: Vec::new(), data: NodeData::Root, range: 0..text.len() };
        Builder {
            text,
            nodes: vec![root],
            namespaces: Namespaces::new(),
            namespace_start: 1,
            attributes: Vec::new(),
            attribute_total: 0,
            parent_prefixes: vec![""],
            entities: Vec::new(),
            open_text: None,
            parent: 0,
            tag: None,
            guard: LoopGuard::default(),
        }
    }

    /// Finish the tree. Gives an error for no root element or one left open.
    pub(super) fn finish(self) -> Step<Document<'t>> {
        if !self.nodes[0].children.iter().any(|&child| matches!(self.nodes[child].data, NodeData::Element { .. })) {
            return malformed("no root element");
        }
        if self.parent_prefixes.len() > 1 {
            return malformed("the root element is not closed");
        }
        Ok(Document::new(self.text, self.nodes, self.namespaces))
    }

    fn append_node(&mut self, data: NodeData<'t>, range: Range<usize>) -> usize {
        let id = self.nodes.len();
        self.nodes.push(NodeRecord { parent: Some(self.parent), children: Vec::new(), data, range });
        self.nodes[self.parent].children.push(id);
        id
    }

    /// Add text, joined to the text node just added when nothing came between.
    pub(super) fn append_text(&mut self, text: &str, range: Range<usize>) -> Step<()> {
        match self.open_text {
            Some(id) => {
                if let NodeData::Text(joined) = &mut self.nodes[id].data {
                    joined.push_str(text);
                }
            }
            None => self.open_text = Some(self.append_node(NodeData::Text(text.to_string()), range)),
        }
        Ok(())
    }

    fn end_text(&mut self) {
        self.open_text = None;
    }

    pub(super) fn processing_instruction(&mut self, range: Range<usize>) -> Step<()> {
        self.end_text();
        self.append_node(NodeData::ProcessingInstruction, range);
        Ok(())
    }

    pub(super) fn comment(&mut self, range: Range<usize>) -> Step<()> {
        self.end_text();
        self.append_node(NodeData::Comment, range);
        Ok(())
    }

    pub(super) fn entity_declared(&mut self, name: &'t str, value: Range<usize>) {
        self.entities.push((name, value));
    }

    pub(super) fn text(&mut self, text: &'t str, range: Range<usize>) -> Step<()> {
        self.expand_text(text, range)
    }

    pub(super) fn cdata(&mut self, text: &'t str, range: Range<usize>) -> Step<()> {
        self.expand_cdata(text, range)
    }

    /// Begin an element at the position its tag starts.
    pub(super) fn element_start(&mut self, prefix: &'t str, local: &'t str, start: usize) -> Step<()> {
        self.end_text();
        if prefix == XMLNS {
            return malformed("an element named with the xmlns prefix");
        }
        self.tag = Some(TagName { prefix, local, start });
        Ok(())
    }

    /// Take an attribute of the element begun: a namespace declaration is bound, any other is kept
    /// for the check at the tag's end.
    pub(super) fn attribute(&mut self, prefix: &'t str, local: &'t str, value: Range<usize>) -> Step<()> {
        let value = self.attribute_value(value)?;
        let own = self.namespace_start..self.namespaces.count();
        if prefix == XMLNS {
            if value == XMLNS_URI {
                return malformed("the xmlns namespace declared");
            }
            let xml_uri = value == XML_URI;
            if (local == XML_PREFIX) != xml_uri {
                return malformed("the xml prefix and its namespace bound apart");
            }
            if self.namespaces.binds(own, Some(local)) {
                return malformed("a prefix declared twice on one element");
            }
            if !xml_uri {
                self.namespaces.bind(Some(local), value)?;
            }
        } else if local == XMLNS {
            if value == XML_URI || value == XMLNS_URI {
                return malformed("a reserved namespace declared as the default");
            }
            if self.namespaces.binds(own, None) {
                return malformed("the default namespace declared twice on one element");
            }
            self.namespaces.bind(None, value)?;
        } else {
            self.attributes.push((prefix, local));
        }
        Ok(())
    }

    /// End a tag: an empty element is added, an open one becomes the parent, an end tag closes the
    /// parent.
    pub(super) fn element_end(&mut self, end: TagEnd<'t>, range: Range<usize>) -> Step<()> {
        self.end_text();
        let Some(tag) = self.tag else {
            return malformed("an end tag in an entity closes an element the entity did not open");
        };
        let scope = self.scope();
        self.namespace_start = self.namespaces.count();
        self.check_attributes(scope.clone())?;
        match end {
            TagEnd::Empty | TagEnd::Open => {
                let namespace = self.namespaces.find(scope.clone(), tag.prefix)?;
                let id = self.append_node(NodeData::Element { namespace, local_name: tag.local, scope }, tag.start..range.end);
                if matches!(end, TagEnd::Open) {
                    self.parent = id;
                    self.parent_prefixes.push(tag.prefix);
                }
            }
            TagEnd::Close(prefix, local) => {
                let parent_prefix = self.parent_prefixes.last().copied().unwrap_or_default();
                let parent = &mut self.nodes[self.parent];
                parent.range.end = range.end;
                if let NodeData::Element { local_name, .. } = parent.data
                    && (prefix != parent_prefix || local != local_name)
                {
                    return malformed("an end tag names another element");
                }
                let Some(up) = parent.parent else {
                    return malformed("an end tag in an entity closes the root");
                };
                self.parent = up;
                self.parent_prefixes.pop();
            }
        }
        Ok(())
    }

    /// Give the range of bindings in force on the element begun: its own declarations and its
    /// parent's bindings those leave in force.
    fn scope(&mut self) -> Range<usize> {
        if let NodeData::Element { scope: parent_scope, .. } = &self.nodes[self.parent].data {
            let parent_scope = parent_scope.clone();
            if self.namespace_start == self.namespaces.count() {
                return parent_scope;
            }
            let own = self.namespace_start..self.namespaces.count();
            for place in parent_scope {
                if !self.namespaces.binds(own.clone(), self.namespaces.prefix_at(place)) {
                    self.namespaces.bind_again(place);
                }
            }
        }
        self.namespace_start..self.namespaces.count()
    }

    /// Check the attributes kept against the bindings in force: each prefix bound, and no two with
    /// one expanded name.
    fn check_attributes(&mut self, scope: Range<usize>) -> Step<()> {
        if self.attributes.is_empty() {
            return Ok(());
        }
        if self.attributes.len() > MOST_ATTRIBUTES_ON_AN_ELEMENT || self.attribute_total + self.attributes.len() >= u32::MAX as usize {
            return malformed("too many attributes");
        }
        let mut checked: Vec<(Option<usize>, &str)> = Vec::with_capacity(self.attributes.len());
        for (prefix, local) in std::mem::take(&mut self.attributes) {
            let namespace = match prefix {
                XML_PREFIX => Some(0),
                "" => None,
                prefix => self.namespaces.find(scope.clone(), prefix)?,
            };
            let uri = namespace.map(|position| self.namespaces.uri(position));
            if checked.iter().any(|&(other, name)| name == local && other.map(|position| self.namespaces.uri(position)) == uri) {
                return malformed("an attribute given twice");
            }
            checked.push((namespace, local));
        }
        self.attribute_total += checked.len();
        Ok(())
    }
}
