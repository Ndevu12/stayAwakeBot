//! Applies merge keys as main's 6.0.3 SafeConstructor does: a mapping's pairs become the merged
//! mappings' pairs, later lists first, then its own. A merged list is held once and referred to,
//! never copied, and merging the same anchors again and again stays small.

use std::cell::RefCell;
use std::rc::Rc;

use super::super::nodes::{NodeId, NodeValue};
use super::super::scanner::Scanned;
use super::super::error::YamlError;
use super::super::resolver::STR_TAG;
use super::{Constructor, MAX_MERGE_CHAIN, MERGE_TAG, VALUE_TAG};
use saw_model::python_text::exception::PythonException;

/// The most pairs merging may step over before saw stops reading.
pub const MAX_MERGE_STEPS: usize = 4_000_000;

/// A pair of a mapping, or a run of pairs taken from a merged mapping.
#[derive(Clone)]
pub enum Item {
    Pair(NodeId, NodeId),
    Run(Rc<[Item]>, usize),
}

/// The pairs a mapping node holds, as main's node keeps them in a list.
pub struct PairList {
    items: Rc<[Item]>,
    has_runs: bool,
}

impl PairList {
    /// Hold items. Takes them. Returns the list.
    fn new(items: Vec<Item>) -> PairList {
        let has_runs = items.iter().any(|item| matches!(item, Item::Run(..)));
        PairList { items: items.into(), has_runs }
    }

    /// Count the pairs. Returns the count.
    pub fn count(&self) -> usize {
        count(&self.items)
    }

    /// Return the pair at a position. Takes the position. Returns the key and value nodes.
    pub fn element_at(&self, index: usize) -> Option<(NodeId, NodeId)> {
        if !self.has_runs {
            return match self.items.get(index) {
                Some(Item::Pair(key, value)) => Some((*key, *value)),
                _ => None,
            };
        }
        element_at(&self.items, index)
    }

    /// Return the items, shared. Returns them.
    pub fn items(&self) -> Rc<[Item]> {
        Rc::clone(&self.items)
    }
}

fn count(items: &[Item]) -> usize {
    items.iter().map(|item| if let Item::Run(_, length) = item { *length } else { 1 }).fold(0, usize::saturating_add)
}

fn element_at(items: &[Item], mut index: usize) -> Option<(NodeId, NodeId)> {
    for item in items {
        match item {
            Item::Pair(key, value) if index == 0 => return Some((*key, *value)),
            Item::Pair(..) => index -= 1,
            Item::Run(run, length) if index < *length => return element_at(run, index),
            Item::Run(_, length) => index -= length,
        }
    }
    None
}

/// Remove the pair at a position. Takes the items and the position. Returns the items without it.
fn without(items: &[Item], mut index: usize) -> Vec<Item> {
    let mut kept = Vec::with_capacity(items.len() + 1);
    for item in items {
        match item {
            Item::Pair(..) if index == 0 => {}
            Item::Run(run, length) if index < *length => {
                let rest: Rc<[Item]> = without(run, index).into();
                kept.push(Item::Run(Rc::clone(&rest), count(&rest)));
            }
            other => kept.push(other.clone()),
        }
        let length = if let Item::Run(_, length) = item { *length } else { 1 };
        index = index.wrapping_sub(length);
    }
    kept
}

impl Constructor<'_> {
    /// Return the pair list of a mapping node. Takes the node. Returns the list.
    pub(super) fn list_of(&mut self, node: NodeId) -> Rc<RefCell<PairList>> {
        let nodes = self.nodes;
        Rc::clone(self.lists.entry(node).or_insert_with(|| {
            let items = match &nodes[node].value {
                NodeValue::Mapping(pairs) => pairs.iter().map(|(key, value)| Item::Pair(*key, *value)).collect(),
                _ => Vec::new(),
            };
            Rc::new(RefCell::new(PairList::new(items)))
        }))
    }

    /// Take a step over a pair. Returns nothing, or the error once the steps run out.
    fn step(&mut self) -> Scanned<()> {
        self.steps_left = self.steps_left.checked_sub(1).ok_or_else(|| {
            YamlError::python(PythonException::BeyondSawLimit, format!("merge keys expand past {MAX_MERGE_STEPS} pairs"))
        })?;
        Ok(())
    }

    /// Replace a mapping's merge keys by the pairs they merge. Takes the mapping node and how
    /// deep in merges it is.
    pub(super) fn flatten(&mut self, node: NodeId, depth: usize) -> Scanned<()> {
        if self.flattened.contains(&node) {
            return Ok(());
        }
        if depth > MAX_MERGE_CHAIN {
            return Err(Self::too_deep());
        }
        let mut merge: Vec<Item> = Vec::new();
        let mut index = 0;
        loop {
            let list = self.list_of(node);
            let (pair, has_runs) = (list.borrow().element_at(index), list.borrow().has_runs);
            let Some((key, value)) = pair else { break };
            if has_runs {
                self.step()?;
            }
            if self.tags[key] == MERGE_TAG {
                let rest = without(&list.borrow().items(), index);
                *list.borrow_mut() = PairList::new(rest);
                match &self.nodes[value].value {
                    NodeValue::Mapping(_) => {
                        self.flatten(value, depth + 1)?;
                        merge.push(run(&self.list_of(value).borrow()));
                    }
                    NodeValue::Sequence(subnodes) => {
                        let mut submerge = Vec::new();
                        for subnode in subnodes {
                            if !matches!(self.nodes[*subnode].value, NodeValue::Mapping(_)) {
                                let problem = format!("expected a mapping for merging, but found {}", self.nodes[*subnode].id());
                                return Err(self.error(Some("while constructing a mapping"), Some(self.nodes[node].start), &problem, self.nodes[*subnode].start));
                            }
                            self.flatten(*subnode, depth + 1)?;
                            submerge.push(self.list_of(*subnode));
                        }
                        for list in submerge.iter().rev() {
                            merge.push(run(&list.borrow()));
                        }
                    }
                    NodeValue::Scalar(_) => {
                        let problem = format!("expected a mapping or list of mappings for merging, but found {}", self.nodes[value].id());
                        return Err(self.error(Some("while constructing a mapping"), Some(self.nodes[node].start), &problem, self.nodes[value].start));
                    }
                }
            } else {
                if self.tags[key] == VALUE_TAG {
                    self.tags[key] = STR_TAG.to_string();
                }
                index += 1;
            }
        }
        if !merge.is_empty() {
            let current = self.list_of(node);
            merge.extend(current.borrow().items().iter().cloned());
            self.lists.insert(node, Rc::new(RefCell::new(PairList::new(merge))));
        }
        self.flattened.insert(node);
        Ok(())
    }
}

/// Take a list's pairs as they stand, as one run. Takes the list. Returns the run.
fn run(list: &PairList) -> Item {
    Item::Run(list.items(), count(&list.items))
}
