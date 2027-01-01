//! Reads the arguments of a call from its source text, the plain text of each string literal
//! blanked and each interpolation in one kept.

const CALL_LIMIT: usize = 4_000;

/// Gives the top-level arguments of a call whose text starts just after its opening parenthesis.
pub fn call_arguments(text: &str, from: usize) -> Vec<String> {
    let characters: Vec<char> = text[from..].chars().take(CALL_LIMIT).collect();
    let mut arguments = vec![String::new()];
    let (mut depth, mut at) = (0usize, 0usize);
    while at < characters.len() {
        let character = characters[at];
        let current = arguments.last_mut().expect("one argument is always open");
        match character {
            '"' | '\'' | '`' => {
                at = read_string(&characters, at, current);
                continue;
            }
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth == 0 => return arguments,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                arguments.push(String::new());
                at += 1;
                continue;
            }
            _ => {}
        }
        current.push(character);
        at += 1;
    }
    arguments
}

/// Copies a string literal's interpolations into an argument, blanking the rest. Gives where
/// reading goes on.
fn read_string(characters: &[char], start: usize, argument: &mut String) -> usize {
    let quote = characters[start];
    let triple = quote != '`' && characters.get(start + 1) == Some(&quote) && characters.get(start + 2) == Some(&quote);
    let interpolates = quote == '`' || is_formatted_string(characters, start);
    let mut at = start + if triple { 3 } else { 1 };
    argument.push(' ');
    while at < characters.len() {
        let character = characters[at];
        if character == '\\' {
            at += 2;
        } else if character == quote && (!triple || characters.get(at + 1..at + 3) == Some(&[quote, quote][..])) {
            return at + if triple { 3 } else { 1 };
        } else if character == '\n' && !triple && quote != '`' {
            return at;
        } else if interpolates && opens_interpolation(characters, at, quote) {
            at = copy_interpolation(characters, at + if quote == '`' { 2 } else { 1 }, argument);
        } else if interpolates && quote != '`' && character == '{' {
            at += 2;
        } else {
            at += 1;
        }
    }
    at
}

/// Tells whether a quote opens a Python formatted string, an `f` prefix before it.
fn is_formatted_string(characters: &[char], quote_at: usize) -> bool {
    let before = |back: usize| quote_at.checked_sub(back).map(|at| characters[at]);
    let prefixed = |at: usize| matches!(before(at), Some('f' | 'F'));
    let word_before = |at: usize| before(at).is_some_and(|character| character.is_alphanumeric() || character == '_');
    (prefixed(1) && !word_before(2)) || (prefixed(1) && matches!(before(2), Some('r' | 'R')) && !word_before(3))
        || (matches!(before(1), Some('r' | 'R')) && prefixed(2) && !word_before(3))
}

/// Tells whether an interpolation opens at a place in a string.
fn opens_interpolation(characters: &[char], at: usize, quote: char) -> bool {
    match quote {
        '`' => characters[at] == '$' && characters.get(at + 1) == Some(&'{'),
        _ => characters[at] == '{' && characters.get(at + 1) != Some(&'{'),
    }
}

/// Copies an interpolation's expression into an argument. Gives the place after its closing brace.
fn copy_interpolation(characters: &[char], start: usize, argument: &mut String) -> usize {
    let mut depth = 0usize;
    argument.push(' ');
    for (offset, character) in characters[start..].iter().enumerate() {
        match character {
            '{' => depth += 1,
            '}' if depth == 0 => {
                argument.push(' ');
                return start + offset + 1;
            }
            '}' => depth -= 1,
            _ => {}
        }
        argument.push(*character);
    }
    characters.len()
}
