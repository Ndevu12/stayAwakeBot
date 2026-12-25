//! Reads a bracketed class as Python's parser reads it.

use super::escapes::{class_escape, plain};
use super::reader::{Reader, Token};
use super::{ClassItem, Node};
use crate::patterns::PatternError;

fn bad_range() -> PatternError {
    PatternError::Invalid("bad character range".to_string())
}

/// Read one member of a class. Takes the reader and the token already taken. Returns the member.
fn member(reader: &mut Reader, token: Token) -> Result<ClassItem, PatternError> {
    match token {
        Token::Escape(letter) => class_escape(reader, letter),
        Token::Char(ch) => Ok(ClassItem::Literal(plain(u32::from(ch))?)),
    }
}

/// Keep the first of each repeated member. Takes the members. Returns them without repeats.
pub(super) fn unique(items: Vec<ClassItem>) -> Vec<ClassItem> {
    let mut kept: Vec<ClassItem> = Vec::new();
    for item in items {
        if !kept.contains(&item) {
            kept.push(item);
        }
    }
    kept
}

/// Read a class after its opening bracket. Takes the reader. Returns the node Python's parser
/// makes of it: a literal, a negated literal or a class.
pub(super) fn class(reader: &mut Reader) -> Result<Node, PatternError> {
    let unterminated = || PatternError::Invalid("unterminated character set".to_string());
    let negate = reader.eat('^');
    let mut items = Vec::new();
    loop {
        let token = reader.next().ok_or_else(unterminated)?;
        if token == Token::Char(']') && !items.is_empty() {
            break;
        }
        let first = member(reader, token)?;
        if !reader.eat('-') {
            items.push(first);
            continue;
        }
        let second = reader.next().ok_or_else(unterminated)?;
        if second == Token::Char(']') {
            items.push(first);
            items.push(ClassItem::Literal(u32::from('-')));
            break;
        }
        let ClassItem::Literal(low) = first else { return Err(bad_range()) };
        let ClassItem::Literal(high) = member(reader, second)? else { return Err(bad_range()) };
        if high < low {
            return Err(bad_range());
        }
        items.push(ClassItem::Range(low, high));
    }
    let items = unique(items);
    if let [ClassItem::Literal(code)] = items.as_slice() {
        return Ok(if negate { Node::NotLiteral(*code) } else { Node::Literal(*code) });
    }
    let mut members = if negate { vec![ClassItem::Negate] } else { Vec::new() };
    members.extend(items);
    Ok(Node::Class(members))
}
