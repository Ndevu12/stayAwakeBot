//! Builds values from a document's nodes as main's SafeConstructor does: a collection is made
//! empty when first reached and filled later, in the order main fills it.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;

use crate::data_value::{Shared, Value, python_text_repr};

use super::error::{Mark, PythonException, YamlError};
use super::nodes::{Node, NodeId, NodeValue};
use super::scanner::Scanned;

mod folding;
mod merging;
mod scalars;
mod timestamps;

use folding::Fold;
use merging::PairList;

pub const MERGE_TAG: &str = "tag:yaml.org,2002:merge";
pub const VALUE_TAG: &str = "tag:yaml.org,2002:value";
const TAG: &str = "tag:yaml.org,2002:";

/// The deepest chain of merged mappings followed, the depth at which main's constructor runs out
/// of Python's recursion limit.
pub const MAX_MERGE_CHAIN: usize = 990;

/// The most mappings a chain of '=' keys passes through, the length at which main's constructor
/// runs out of Python's recursion limit.
pub const MAX_VALUE_CHAIN: usize = 987;

/// A collection made empty, waiting to be filled.
enum Pending {
    Sequence(NodeId, Shared<Value>),
    Mapping(NodeId, Shared<(Value, Value)>),
    Set(NodeId, Shared<Value>),
    Pairs(NodeId, Shared<Value>, &'static str),
}

/// The constructor's state for one document.
pub struct Constructor<'graph> {
    nodes: &'graph [Node],
    source: &'graph [char],
    tags: Vec<String>,
    constructed: HashMap<NodeId, Value>,
    pending: VecDeque<Pending>,
    lists: HashMap<NodeId, Rc<RefCell<PairList>>>,
    flattened: HashSet<NodeId>,
    shared_nan: HashSet<NodeId>,
    folds: HashMap<usize, (Rc<[merging::Item]>, Rc<Fold>)>,
    steps_left: usize,
}

impl<'graph> Constructor<'graph> {
    /// Prepare to construct a document. Takes the nodes and the text's characters. Returns the constructor.
    pub fn new(nodes: &'graph [Node], source: &'graph [char]) -> Constructor<'graph> {
        Constructor {
            nodes,
            source,
            tags: nodes.iter().map(|node| node.tag.clone()).collect(),
            constructed: HashMap::new(),
            pending: VecDeque::new(),
            lists: HashMap::new(),
            flattened: HashSet::new(),
            shared_nan: HashSet::new(),
            folds: HashMap::new(),
            steps_left: merging::MAX_MERGE_STEPS,
        }
    }

    /// Build the value of a document. Takes its root node. Returns the value.
    pub fn construct_document(&mut self, root: NodeId) -> Scanned<Value> {
        let value = self.construct_object(root)?;
        while let Some(task) = self.pending.pop_front() {
            match task {
                Pending::Sequence(node, items) => {
                    let NodeValue::Sequence(children) = &self.nodes[node].value else {
                        return Err(self.expected(node, "expected a sequence node, but found"));
                    };
                    let mut values = Vec::with_capacity(children.len());
                    for child in children {
                        values.push(self.construct_object(*child)?);
                    }
                    items.fill(values);
                }
                Pending::Mapping(node, entries) => {
                    let fold = self.construct_mapping(node)?;
                    entries.fill(fold.entries());
                }
                Pending::Set(node, items) => {
                    let fold = self.construct_mapping(node)?;
                    items.fill(fold.entries().into_iter().map(|(key, _)| key).collect());
                }
                Pending::Pairs(node, items, context) => {
                    let pairs = self.construct_pairs(node, context)?;
                    items.fill(pairs);
                }
            }
        }
        Ok(value)
    }

    /// Build the value of a node, or return the one already built. Takes the node. Returns the value.
    pub(super) fn construct_object(&mut self, node: NodeId) -> Scanned<Value> {
        if let Some(value) = self.constructed.get(&node) {
            return Ok(value.clone());
        }
        let tag = self.tags[node].clone();
        let value = match tag.strip_prefix(TAG).unwrap_or("") {
            "null" => self.scalar_text(node).map(|_| Value::Null)?,
            "bool" => self.construct_bool(node)?,
            "int" => self.construct_int(node)?,
            "float" => self.construct_float(node)?,
            "binary" => self.construct_binary(node)?,
            "timestamp" => self.construct_timestamp(node)?,
            "str" => self.construct_str(node)?,
            "seq" => self.later(|items| Pending::Sequence(node, items.clone()), Value::List),
            "omap" => self.later(|items| Pending::Pairs(node, items.clone(), "while constructing an ordered map"), Value::List),
            "pairs" => self.later(|items| Pending::Pairs(node, items.clone(), "while constructing pairs"), Value::List),
            "set" => self.later(|items| Pending::Set(node, items.clone()), Value::Set),
            "map" => {
                let entries = Shared::pending();
                self.pending.push_back(Pending::Mapping(node, entries.clone()));
                Value::Map(entries)
            }
            _ => {
                let problem = format!("could not determine a constructor for the tag {}", python_text_repr(&tag));
                return Err(self.error(None, None, &problem, self.nodes[node].start));
            }
        };
        self.constructed.insert(node, value.clone());
        Ok(value)
    }

    /// Make an empty list or set and queue its filling. Takes the task to queue and the value
    /// kind. Returns the value.
    fn later(&mut self, task: impl FnOnce(&Shared<Value>) -> Pending, kind: fn(Shared<Value>) -> Value) -> Value {
        let items = Shared::pending();
        self.pending.push_back(task(&items));
        kind(items)
    }

    fn construct_pairs(&mut self, node: NodeId, context: &'static str) -> Scanned<Vec<Value>> {
        let start = self.nodes[node].start;
        let NodeValue::Sequence(children) = &self.nodes[node].value else {
            let problem = format!("expected a sequence, but found {}", self.nodes[node].id());
            return Err(self.error(Some(context), Some(start), &problem, start));
        };
        let mut pairs = Vec::with_capacity(children.len());
        for child in children {
            let child_start = self.nodes[*child].start;
            if !matches!(self.nodes[*child].value, NodeValue::Mapping(_)) {
                let problem = format!("expected a mapping of length 1, but found {}", self.nodes[*child].id());
                return Err(self.error(Some(context), Some(start), &problem, child_start));
            }
            let list = self.list_of(*child);
            let count = list.borrow().count();
            let first = list.borrow().element_at(0);
            let Some((key, value)) = first.filter(|_| count == 1) else {
                let problem = format!("expected a single mapping item, but found {count} items");
                return Err(self.error(Some(context), Some(start), &problem, child_start));
            };
            let key = self.construct_object(key)?;
            let value = self.construct_object(value)?;
            pairs.push(Value::Pair(Rc::new((key, value))));
        }
        Ok(pairs)
    }

    fn error(&self, context: Option<&str>, context_mark: Option<Mark>, problem: &str, problem_mark: Mark) -> YamlError {
        YamlError::marked(self.source, context, context_mark, problem, problem_mark)
    }

    /// Build the error for a node of the wrong kind. Takes the node and the problem before its
    /// kind. Returns the error.
    fn expected(&self, node: NodeId, problem: &str) -> YamlError {
        self.error(None, None, &format!("{problem} {}", self.nodes[node].id()), self.nodes[node].start)
    }

    fn too_deep() -> YamlError {
        YamlError::python(PythonException::RecursionError, "maximum recursion depth exceeded".to_string())
    }
}
