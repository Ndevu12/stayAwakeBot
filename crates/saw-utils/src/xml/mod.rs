//! The XML reader: a well-formed document read into a tree, its internal entities expanded and its
//! namespaces resolved, with no file or network ever opened for an external entity.

mod builder;
mod chars;
mod content;
mod cursor;
mod expansion;
mod names;
mod namespaces;
mod prolog;
mod tree;

pub use tree::{Document, Node, NodeKind};

/// Why a text is not a well-formed XML document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlError {
    /// A reference to an entity no declaration names: the name and where its `&` sits.
    UnknownEntity { name: String, offset: usize },
    /// Anything else that makes the text not well-formed.
    NotWellFormed(&'static str),
}

impl std::fmt::Display for XmlError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            XmlError::UnknownEntity { name, .. } => write!(formatter, "unknown entity reference '&{name};'"),
            XmlError::NotWellFormed(reason) => write!(formatter, "not well-formed XML: {reason}"),
        }
    }
}

impl std::error::Error for XmlError {}

impl<'t> Document<'t> {
    /// Read a document, a document type allowed. Gives why the text is not well-formed when it is
    /// not.
    pub fn parse(text: &'t str) -> Result<Self, XmlError> {
        let mut builder = builder::Builder::new(text);
        prolog::document(text, &mut builder)?;
        builder.finish()
    }
}
