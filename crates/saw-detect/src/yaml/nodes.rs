//! The nodes of a document's graph, as main's composer builds them.

use super::error::Mark;
use saw_model::python_text::surrogate_text::SurrogateText;

/// The index of a node in the graph.
pub type NodeId = usize;

/// What a node holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeValue {
    Scalar(SurrogateText),
    Sequence(Vec<NodeId>),
    Mapping(Vec<(NodeId, NodeId)>),
}

/// A node: its tag, what it holds and where it starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub tag: String,
    pub value: NodeValue,
    pub start: Mark,
}

impl Node {
    /// Name the node's kind as main's YAML library names it in an error. Returns the name.
    pub fn id(&self) -> &'static str {
        match self.value {
            NodeValue::Scalar(_) => "scalar",
            NodeValue::Sequence(_) => "sequence",
            NodeValue::Mapping(_) => "mapping",
        }
    }
}
