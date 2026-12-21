//! The safe-text forms the fix's report writes, taking plain Rust text.

use saw_model::finding::Finding;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text;

/// Make text safe for a plain-text line.
pub(crate) fn plain(text: &str, limit: usize) -> String {
    safe_text::plain(&SurrogateText::Text(text.to_string()), limit)
}

/// Show text as Markdown inline code.
pub(crate) fn code(text: &str, limit: usize) -> String {
    safe_text::code(&SurrogateText::Text(text.to_string()), limit)
}

/// Make text safe inside a Markdown code span.
pub(crate) fn sanitized(text: &str, limit: usize) -> String {
    safe_text::sanitized(&SurrogateText::Text(text.to_string()), limit)
}

/// Write where a finding is: its path, and its line when it has one.
pub(crate) fn location(path: &str, line: Option<u64>) -> String {
    match line.filter(|line| *line != 0) {
        Some(line) => format!("{path}:{line}"),
        None => path.to_string(),
    }
}

/// Write where a finding is, its path's lone surrogates kept.
pub(crate) fn finding_location(finding: &Finding) -> SurrogateText {
    match finding.line.filter(|line| *line != 0) {
        Some(line) => SurrogateText::surrounded("", &finding.path, &format!(":{line}")),
        None => finding.path.clone(),
    }
}
