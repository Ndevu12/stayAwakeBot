//! Reads a setting's key the way git does: its section and name in any case, its subsection as written.

/// Spell a setting's key the one way git reads it: its section and name in lower case, its subsection as written.
pub fn as_git_reads_it(key: &str) -> String {
    let (section, rest) = key.split_once('.').unwrap_or((key, ""));
    match rest.rsplit_once('.') {
        Some((subsection, name)) => format!("{}.{subsection}.{}", section.to_ascii_lowercase(), name.to_ascii_lowercase()),
        None if key.contains('.') => format!("{}.{}", section.to_ascii_lowercase(), rest.to_ascii_lowercase()),
        None => section.to_ascii_lowercase(),
    }
}
