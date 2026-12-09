//! Reads what follows an opening parenthesis: groups, names, look-arounds and inline flags.

use super::branches::alternatives;
use super::escapes::backreference;
use super::reader::{Reader, Token};
use super::{Flags, Node, State};
use crate::patterns::PatternError;

fn invalid(what: &str) -> PatternError {
    PatternError::Invalid(what.to_string())
}

/// Read a flag letter. Takes the letter. Returns the flag, or why the engine refuses it.
fn flag(letter: char) -> Result<Option<Flags>, PatternError> {
    Ok(Some(match letter {
        'i' => Flags::IGNORE_CASE,
        'm' => Flags::MULTILINE,
        's' => Flags::DOT_ALL,
        'a' => Flags::ASCII,
        'u' => Flags::UNICODE,
        'L' => return Err(invalid("bad inline flags: cannot use 'L' flag with a str pattern")),
        'x' | 't' => return Err(PatternError::Unsupported(format!("the inline flag {letter:?}"))),
        _ => return Ok(None),
    }))
}

/// Read a group after its opening parenthesis. Takes the reader, the parser's state, the nesting
/// depth and whether global flags may stand here. Returns its node, or None for a comment or
/// global flags.
pub(super) fn group(reader: &mut Reader, state: &mut State, depth: usize, may_set_flags: bool) -> Result<Option<Node>, PatternError> {
    let unterminated = || invalid("missing ), unterminated subpattern");
    let mut name = None;
    let (mut add, mut remove, mut capture, mut atomic) = (Flags(0), Flags(0), true, false);
    if reader.eat('?') {
        match reader.next() {
            Some(Token::Char('P')) => {
                if reader.eat('<') {
                    name = Some(group_name(reader.take_name('>')?)?);
                } else if reader.eat('=') {
                    let name = group_name(reader.take_name(')')?)?;
                    let index = *state.names.get(&name).ok_or_else(|| invalid("unknown group name"))?;
                    return backreference(state, index).map(Some);
                } else {
                    return Err(invalid("unknown extension ?P"));
                }
            }
            Some(Token::Char(':')) => capture = false,
            Some(Token::Char('#')) => {
                while reader.next().ok_or_else(|| invalid("missing ), unterminated comment"))? != Token::Char(')') {}
                return Ok(None);
            }
            Some(Token::Char(ch @ ('=' | '!' | '<'))) => return look(reader, state, depth, ch).map(Some),
            Some(Token::Char('>')) => (capture, atomic) = (false, true),
            Some(Token::Char('(')) => return Err(PatternError::Unsupported("a conditional group".to_string())),
            Some(Token::Char(ch)) if ch == '-' || flag(ch)?.is_some() => {
                match inline_flags(reader, ch)? {
                    InlineFlags::Global(on) if may_set_flags => {
                        state.flags = Flags(state.flags.0 | on.0);
                        return Ok(None);
                    }
                    InlineFlags::Global(_) => return Err(invalid("global flags not at the start of the expression")),
                    InlineFlags::Scoped(on, off) => (add, remove, capture) = (on, off, false),
                }
            }
            _ => return Err(invalid("unknown extension")),
        }
    }
    let index = if capture { Some(state.open_group(name)?) } else { None };
    let body = alternatives(reader, state, depth)?;
    if !reader.eat(')') {
        return Err(unterminated());
    }
    if let Some(index) = index {
        state.closed[index] = true;
    }
    Ok(Some(if atomic { Node::Atomic(body) } else { Node::Group { index, add, remove, body } }))
}

/// Accept a group name. Takes the name. Returns it, or why the engine refuses it.
fn group_name(name: String) -> Result<String, PatternError> {
    let mut chars = name.chars();
    let starts = chars.next().is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_');
    if !starts || !chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_') {
        return Err(PatternError::Unsupported(format!("the group name {name:?}")));
    }
    Ok(name)
}

/// Read a look-ahead or look-behind after `(?`. Takes the reader, the parser's state, the nesting
/// depth and the character after `?`. Returns its node.
fn look(reader: &mut Reader, state: &mut State, depth: usize, ch: char) -> Result<Node, PatternError> {
    let (behind, kind) = if ch == '<' {
        match reader.next() {
            Some(Token::Char(kind @ ('=' | '!'))) => (true, kind),
            _ => return Err(invalid("unknown extension ?<")),
        }
    } else {
        (false, ch)
    };
    let outer = state.in_lookbehind;
    state.in_lookbehind |= behind;
    let body = alternatives(reader, state, depth)?;
    state.in_lookbehind = outer;
    if !reader.eat(')') {
        return Err(invalid("missing ), unterminated subpattern"));
    }
    if kind == '!' && body.is_empty() {
        return Ok(Node::Failure);
    }
    Ok(Node::Look { behind, negative: kind == '!', body })
}

/// Inline flags: global ones for the whole pattern, or the ones a group turns on and off.
enum InlineFlags {
    Global(Flags),
    Scoped(Flags, Flags),
}

/// Read inline flags after their first letter. Takes the reader and the first letter. Returns the
/// flags.
fn inline_flags(reader: &mut Reader, first: char) -> Result<InlineFlags, PatternError> {
    let types = Flags(Flags::ASCII.0 | Flags::UNICODE.0);
    let (mut add, mut remove, mut letter) = (Flags(0), Flags(0), first);
    if letter != '-' {
        loop {
            let on = flag(letter)?.ok_or_else(|| invalid("unknown flag"))?;
            add = Flags(add.0 | on.0);
            if on.0 & types.0 != 0 && add.0 & types.0 != on.0 {
                return Err(invalid("bad inline flags: flags 'a', 'u' and 'L' are incompatible"));
            }
            match reader.next() {
                Some(Token::Char(next @ (')' | '-' | ':'))) => {
                    letter = next;
                    break;
                }
                Some(Token::Char(next)) => letter = next,
                _ => return Err(invalid("missing -, : or )")),
            }
        }
    }
    if letter == ')' {
        return Ok(InlineFlags::Global(add));
    }
    if letter == '-' {
        loop {
            match reader.next() {
                Some(Token::Char(':')) if remove.0 != 0 => break,
                Some(Token::Char(next)) => {
                    let off = flag(next)?.ok_or_else(|| invalid("unknown flag"))?;
                    if off.0 & types.0 != 0 {
                        return Err(invalid("bad inline flags: cannot turn off flags 'a', 'u' and 'L'"));
                    }
                    remove = Flags(remove.0 | off.0);
                }
                _ => return Err(invalid("missing :")),
            }
        }
    }
    if add.0 & remove.0 != 0 {
        return Err(invalid("bad inline flags: flag turned on and off"));
    }
    Ok(InlineFlags::Scoped(add, remove))
}
