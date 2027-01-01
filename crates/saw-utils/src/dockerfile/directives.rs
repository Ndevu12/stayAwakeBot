//! The parser directives at the top of a Dockerfile: `syntax`, `escape` and `check`.

const KNOWN_DIRECTIVES: [&str; 3] = ["syntax", "escape", "check"];

/// Holds one parser directive: its name in lower case, its value and its line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParserDirective {
    pub name: String,
    pub value: String,
    pub line: usize,
}

/// The blanks BuildKit's directive pattern allows around `=` and after the value: space, tab, line
/// feed, form feed and carriage return.
const DIRECTIVE_BLANKS: [char; 5] = [' ', '\t', '\n', '\u{c}', '\r'];

/// Reads a line as `# name=value` for a directive Docker knows. Gives the lower-case name and value.
pub(crate) fn directive_in(line: &str) -> Option<(String, String)> {
    let body = line.trim_start().strip_prefix('#')?.trim_start();
    let name_end = body.find(|ch: char| !ch.is_ascii_alphanumeric()).unwrap_or(body.len());
    let name = &body[..name_end];
    if !name.starts_with(|ch: char| ch.is_ascii_alphabetic()) {
        return None;
    }
    let value = body[name_end..].trim_start_matches(DIRECTIVE_BLANKS).strip_prefix('=')?.trim_matches(DIRECTIVE_BLANKS);
    let name = name.to_ascii_lowercase();
    (!value.is_empty() && KNOWN_DIRECTIVES.contains(&name.as_str())).then(|| (name, value.to_string()))
}

/// Reads the character an `escape` directive names. Gives backslash or backtick, or none.
pub(crate) fn escape_character(value: &str) -> Option<char> {
    match value {
        "\\" => Some('\\'),
        "`" => Some('`'),
        _ => None,
    }
}
