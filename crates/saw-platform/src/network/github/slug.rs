//! Tells whether a text names a GitHub repository as `owner/name`, the way main reads one.

use saw_utils::characters::is_space;

/// Tell whether a text names a repository as `owner/name`: two parts, neither empty, holding no `/`
/// and no space, with one line end allowed after them.
pub fn is_repository_slug(text: &str) -> bool {
    let body = text.strip_suffix('\n').unwrap_or(text);
    body.split_once('/').is_some_and(|(owner, name)| is_part(owner) && is_part(name))
}

/// List, in order, the texts that do not name a repository as `owner/name`.
pub fn invalid_slugs(texts: &[String]) -> Vec<String> {
    texts.iter().filter(|text| !is_repository_slug(text)).cloned().collect()
}

/// Tell whether one part of a slug is a name: not empty, no `/` and no space.
fn is_part(part: &str) -> bool {
    !part.is_empty() && !part.chars().any(|ch| ch == '/' || is_space(ch))
}
