//! Reads the arguments of a call from the code of a source text, its comments and the text of its
//! string literals already blanked.

const CALL_LIMIT: usize = 4_000;

/// Gives the top-level arguments of a call whose code starts just after its opening parenthesis.
pub fn call_arguments(code: &str, from: usize) -> Vec<String> {
    let mut arguments = vec![String::new()];
    let mut depth = 0usize;
    for character in code[from..].chars().take(CALL_LIMIT) {
        match character {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth == 0 => return arguments,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                arguments.push(String::new());
                continue;
            }
            _ => {}
        }
        arguments.last_mut().expect("one argument is always open").push(character);
    }
    arguments
}
