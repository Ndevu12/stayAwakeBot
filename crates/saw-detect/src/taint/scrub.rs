//! Blanks the comments, and optionally the string contents, of JavaScript-like source, keeping every
//! character's position, so a pattern never matches inside them.

/// What the scrub is inside of: a template literal's body, or the code of an interpolation in it
/// with the braces it has opened.
enum Inside {
    TemplateBody,
    Interpolation(usize),
}

/// Blank the comments of source, and the contents of its quoted strings when asked, each blanked
/// character becoming a space and each line break kept. A template literal's body is kept; the code
/// of its interpolations is scrubbed. Takes the source and whether string contents are blanked.
/// Returns the scrubbed source, as many characters long as the source.
pub fn scrubbed(source: &str, blank_strings: bool) -> String {
    let chars: Vec<char> = source.chars().collect();
    let count = chars.len();
    let mut out = String::with_capacity(source.len());
    let mut inside: Vec<Inside> = Vec::new();
    let mut at = 0;
    while at < count {
        let ch = chars[at];
        if let Some(Inside::TemplateBody) = inside.last() {
            if ch == '\\' && at + 1 < count {
                out.push(ch);
                out.push(chars[at + 1]);
                at += 2;
            } else if ch == '`' {
                out.push(ch);
                inside.pop();
                at += 1;
            } else if ch == '$' && at + 1 < count && chars[at + 1] == '{' {
                out.push_str("${");
                inside.push(Inside::Interpolation(0));
                at += 2;
            } else {
                out.push(ch);
                at += 1;
            }
            continue;
        }
        if ch == '/' && at + 1 < count && chars[at + 1] == '/' {
            out.push_str("  ");
            at += 2;
            while at < count && chars[at] != '\n' && chars[at] != '\r' {
                out.push(' ');
                at += 1;
            }
            continue;
        }
        if ch == '/' && at + 1 < count && chars[at + 1] == '*' {
            out.push_str("  ");
            at += 2;
            while at + 1 < count && !(chars[at] == '*' && chars[at + 1] == '/') {
                out.push(if chars[at] == '\n' { '\n' } else { ' ' });
                at += 1;
            }
            if at + 1 < count {
                out.push_str("  ");
                at += 2;
            }
            continue;
        }
        if ch == '`' {
            out.push(ch);
            inside.push(Inside::TemplateBody);
            at += 1;
            continue;
        }
        if ch == '\'' || ch == '"' {
            out.push(ch);
            at = string_scrubbed(&chars, at + 1, ch, blank_strings, &mut out);
            continue;
        }
        if let Some(Inside::Interpolation(depth)) = inside.last_mut() {
            if ch == '{' {
                *depth += 1;
            } else if ch == '}' {
                if *depth == 0 {
                    out.push(ch);
                    inside.pop();
                    at += 1;
                    continue;
                }
                *depth -= 1;
            }
        }
        out.push(ch);
        at += 1;
    }
    out
}

/// Scrub the rest of a quoted string. Takes the source's characters, where the string's contents
/// start, its quote, whether its contents are blanked and the scrubbed source so far. Returns where
/// the source goes on after the string.
fn string_scrubbed(chars: &[char], from: usize, quote: char, blank_strings: bool, out: &mut String) -> usize {
    let mut at = from;
    while at < chars.len() {
        let ch = chars[at];
        if ch == '\\' && at + 1 < chars.len() {
            if blank_strings {
                out.push_str("  ");
            } else {
                out.push(ch);
                out.push(chars[at + 1]);
            }
            at += 2;
            continue;
        }
        if ch == quote {
            out.push(ch);
            return at + 1;
        }
        out.push(if !blank_strings { ch } else if ch == '\n' { '\n' } else { ' ' });
        at += 1;
    }
    at
}
