//! Reads one alternative of a pattern: its literals, classes, groups, look-arounds and repetitions.

use super::class::class;
use super::escapes::{escape, plain};
use super::groups::group;
use super::reader::{Reader, Token};
use super::{Anchor, Flags, Greed, MAX_REPEAT, Node, State};
use crate::patterns::PatternError;

fn invalid(what: &str) -> PatternError {
    PatternError::Invalid(what.to_string())
}

/// Read one alternative. Takes the reader, the parser's state, the nesting depth and whether it is
/// the first alternative of the whole pattern. Returns its nodes, groups without a number or flags
/// spliced in.
pub(super) fn sequence(reader: &mut Reader, state: &mut State, depth: usize, first: bool) -> Result<Vec<Node>, PatternError> {
    let mut nodes: Vec<Node> = Vec::new();
    while let Some(token) = reader.peek() {
        if matches!(token, Token::Char('|' | ')')) {
            break;
        }
        reader.next();
        let node = match token {
            Token::Escape(letter) => escape(reader, state, letter)?,
            Token::Char('[') => class(reader)?,
            Token::Char('.') => Node::Any,
            Token::Char('^') => Node::At(Anchor::Beginning),
            Token::Char('$') => Node::At(Anchor::End),
            Token::Char('(') => match group(reader, state, depth, first && nodes.is_empty())? {
                Some(node) => node,
                None => continue,
            },
            Token::Char(ch @ ('*' | '+' | '?' | '{')) => {
                repeat(reader, &mut nodes, ch)?;
                continue;
            }
            Token::Char(ch) => Node::Literal(plain(u32::from(ch))?),
        };
        nodes.push(node);
    }
    let mut spliced = Vec::new();
    for node in nodes {
        match node {
            Node::Group { index: None, add: Flags(0), remove: Flags(0), body } => spliced.extend(body),
            node => spliced.push(node),
        }
    }
    Ok(spliced)
}

/// Read a count of a `{m,n}` repetition. Takes the digits. Returns the count, or why it is too large.
fn count(digits: &str) -> Result<u64, PatternError> {
    match digits.parse::<u64>() {
        Ok(count) if count < MAX_REPEAT => Ok(count),
        _ => Err(invalid("the repetition number is too large")),
    }
}

/// Apply a repetition to the last node. Takes the reader, the nodes already read and the repetition's
/// first character. Returns why the repetition is refused, if it is.
fn repeat(reader: &mut Reader, nodes: &mut Vec<Node>, ch: char) -> Result<(), PatternError> {
    let (min, max) = match ch {
        '?' => (0, 1),
        '*' => (0, MAX_REPEAT),
        '+' => (1, MAX_REPEAT),
        _ => {
            let here = reader.position();
            if reader.next_is("}") {
                nodes.push(Node::Literal(u32::from('{')));
                return Ok(());
            }
            let low = reader.take_while(usize::MAX, |ch| ch.is_ascii_digit());
            let high = if reader.eat(',') { reader.take_while(usize::MAX, |ch| ch.is_ascii_digit()) } else { low.clone() };
            if !reader.eat('}') {
                reader.seek(here);
                nodes.push(Node::Literal(u32::from('{')));
                return Ok(());
            }
            let min = if low.is_empty() { 0 } else { count(&low)? };
            let max = if high.is_empty() { MAX_REPEAT } else { count(&high)? };
            if max < min {
                return Err(invalid("min repeat greater than max repeat"));
            }
            (min, max)
        }
    };
    let body = match nodes.pop() {
        None | Some(Node::At(_)) => return Err(invalid("nothing to repeat")),
        Some(Node::Repeat { .. }) => return Err(invalid("multiple repeat")),
        Some(Node::Group { index: None, add: Flags(0), remove: Flags(0), body }) => body,
        Some(node) => vec![node],
    };
    let greed = if reader.eat('?') {
        Greed::Lazy
    } else if reader.eat('+') {
        Greed::Possessive
    } else {
        Greed::Greedy
    };
    nodes.push(Node::Repeat { min, max, greed, body });
    Ok(())
}
