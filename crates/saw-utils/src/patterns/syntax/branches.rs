//! Reads alternatives as Python's parser does: it moves a prefix they share out of them, turns
//! alternatives of one character into a class, and measures how wide a pattern can match.

use super::class::unique;
use super::reader::Reader;
use super::sequence::sequence;
use super::{ClassItem, MAX_REPEAT, Node, State};
use crate::patterns::PatternError;

pub(crate) const MAX_WIDTH: u128 = 1 << 64;

/// Read alternatives up to a closing parenthesis or the end. Takes the reader, the parser's state
/// and the nesting depth. Returns the nodes Python's parser makes of them.
pub(super) fn alternatives(reader: &mut Reader, state: &mut State, depth: usize) -> Result<Vec<Node>, PatternError> {
    let mut items: Vec<Vec<Node>> = Vec::new();
    loop {
        let first = depth == 0 && items.is_empty();
        items.push(sequence(reader, state, depth + 1, first)?);
        if !reader.eat('|') {
            break;
        }
    }
    if items.len() == 1 {
        return Ok(items.pop().unwrap_or_default());
    }
    let mut nodes = Vec::new();
    while items.iter().all(|item| !item.is_empty()) && items.iter().all(|item| item[0] == items[0][0]) {
        let prefix = items[0][0].clone();
        for item in &mut items {
            item.remove(0);
        }
        nodes.push(prefix);
    }
    let mut set = Vec::new();
    for item in &items {
        match item.as_slice() {
            [Node::Literal(code)] => set.push(ClassItem::Literal(*code)),
            [Node::Class(members)] if members.first() != Some(&ClassItem::Negate) => set.extend(members.iter().copied()),
            _ => {
                nodes.push(Node::Branch(items));
                return Ok(nodes);
            }
        }
    }
    nodes.push(Node::Class(unique(set)));
    Ok(nodes)
}

/// Measure the fewest and most characters some nodes can match, as Python's `getwidth` does.
/// Takes the nodes. Returns the two widths, each at most Python's widest.
pub(crate) fn width(nodes: &[Node]) -> (u128, u128) {
    let (mut low, mut high) = (0u128, 0u128);
    for node in nodes {
        let (add_low, add_high) = match node {
            Node::Branch(items) => {
                let widths: Vec<(u128, u128)> = items.iter().map(|item| width(item)).collect();
                let least = widths.iter().map(|(least, _)| *least).min().unwrap_or(MAX_WIDTH);
                (least, widths.iter().map(|(_, most)| *most).max().unwrap_or(0))
            }
            Node::Atomic(body) | Node::Group { body, .. } => width(body),
            Node::Repeat { min, max, body, .. } => {
                let (least, most) = width(body);
                let high = if *max == MAX_REPEAT && most > 0 { MAX_WIDTH } else { most * u128::from(*max) };
                (least * u128::from(*min), high)
            }
            Node::Literal(_) | Node::NotLiteral(_) | Node::Any | Node::Class(_) => (1, 1),
            Node::Backreference(_) => (0, MAX_WIDTH),
            Node::Failure | Node::At(_) | Node::Look { .. } => (0, 0),
        };
        low = (low + add_low).min(MAX_WIDTH * 2);
        high = (high + add_high).min(MAX_WIDTH * 2);
    }
    (low.min(MAX_WIDTH), high.min(MAX_WIDTH))
}
