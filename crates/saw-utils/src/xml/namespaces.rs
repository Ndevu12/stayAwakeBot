//! The namespaces a document declares: each distinct prefix and URI once, and the list each element's
//! bindings are a range of.

use std::collections::HashMap;

use super::cursor::{malformed, Step};

pub(super) const XML_PREFIX: &str = "xml";
pub(super) const XMLNS: &str = "xmlns";
pub(super) const XML_URI: &str = "http://www.w3.org/XML/1998/namespace";
pub(super) const XMLNS_URI: &str = "http://www.w3.org/2000/xmlns/";
const MOST_NAMESPACES: usize = u16::MAX as usize;

/// Every distinct prefix and URI, and the bindings in force, each a position in that list.
pub(super) struct Namespaces<'t> {
    distinct: Vec<(Option<&'t str>, String)>,
    positions: HashMap<(Option<&'t str>, String), usize>,
    pub(super) bindings: Vec<usize>,
}

impl<'t> Namespaces<'t> {
    /// Start with the xml prefix bound.
    pub(super) fn new() -> Self {
        let mut namespaces = Namespaces { distinct: Vec::new(), positions: HashMap::new(), bindings: Vec::new() };
        let _ = namespaces.bind(Some(XML_PREFIX), XML_URI.to_string());
        namespaces
    }

    /// Add a binding of a prefix, or of no prefix, to a URI. Gives an error past the most distinct
    /// namespaces a document may declare.
    pub(super) fn bind(&mut self, prefix: Option<&'t str>, uri: String) -> Step<()> {
        let key = (prefix, uri);
        let position = match self.positions.get(&key) {
            Some(&position) => position,
            None => {
                if self.distinct.len() > MOST_NAMESPACES {
                    return malformed("too many namespaces");
                }
                self.distinct.push(key.clone());
                self.positions.insert(key, self.distinct.len() - 1);
                self.distinct.len() - 1
            }
        };
        self.bindings.push(position);
        Ok(())
    }

    /// Bind again the binding at a place in the list.
    pub(super) fn bind_again(&mut self, place: usize) {
        self.bindings.push(self.bindings[place]);
    }

    /// Tell whether bindings in a range bind a prefix, None for the default namespace.
    pub(super) fn binds(&self, range: std::ops::Range<usize>, prefix: Option<&str>) -> bool {
        self.bindings[range].iter().any(|&position| self.distinct[position].0 == prefix)
    }

    /// Find the namespace a prefix, empty for none, names among bindings in a range. Gives None for
    /// no namespace, and an error for a prefix no binding names.
    pub(super) fn find(&self, range: std::ops::Range<usize>, prefix: &str) -> Step<Option<usize>> {
        let wanted = (!prefix.is_empty()).then_some(prefix);
        match self.bindings[range].iter().find(|&&position| self.distinct[position].0 == wanted) {
            Some(&position) => Ok(Some(position)),
            None if prefix.is_empty() => Ok(None),
            None => malformed("a prefix no namespace declaration binds"),
        }
    }

    /// Give the URI of the namespace at a position.
    pub(super) fn uri(&self, position: usize) -> &str {
        &self.distinct[position].1
    }

    pub(super) fn count(&self) -> usize {
        self.bindings.len()
    }

    pub(super) fn prefix_at(&self, place: usize) -> Option<&'t str> {
        self.distinct[self.bindings[place]].0
    }
}
