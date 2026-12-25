//! Where a finding is, as a report line names it: `path:line`, or the commit.

use saw_model::finding::Finding;
use saw_utils::encodings::surrogate_text::{SurrogateText, SurrogateTextBuilder};

/// The most characters a location shows.
const LOCATION_LIMIT: usize = 300;

/// How one surface makes untrusted text safe: takes the text and the most characters to keep.
pub type Encode = fn(&SurrogateText, usize) -> String;

/// Name where a finding is, for one surface. Takes the finding and the surface's encoding. Returns
/// `path:line` with the path cut from its start when long, never the line, or the commit when the
/// finding is a commit.
pub fn location(finding: &Finding, encode: Encode) -> String {
    if is_a_commit(finding) {
        let mut text = SurrogateTextBuilder::with_capacity(7);
        text.push_str("commit ");
        text.push_view(finding.path.view());
        return encode(&text.finish(), LOCATION_LIMIT);
    }
    let line = match finding.line {
        Some(line) if line != 0 => format!(":{line}"),
        _ => String::new(),
    };
    let encoded_line = if line.is_empty() { String::new() } else { encode(&SurrogateText::from(line.as_str()), LOCATION_LIMIT).trim_matches('`').to_string() };
    let room = LOCATION_LIMIT - encoded_line.chars().count() - 1;
    let mut path = encode(&finding.path, LOCATION_LIMIT).trim_matches('`').to_string();
    let length = path.chars().count();
    if length > room {
        path = format!("…{}", path.chars().skip(length - room).collect::<String>());
    }
    let limit = LOCATION_LIMIT + path.chars().count() + encoded_line.chars().count();
    encode(&SurrogateText::from(format!("{path}{line}")), limit)
}

/// Tell whether a finding is a commit. Takes the finding. Returns the answer.
fn is_a_commit(finding: &Finding) -> bool {
    let path = finding.path.as_str().unwrap_or_default();
    finding.commit_sha.as_deref().is_some_and(|commit| !commit.is_empty() && !path.is_empty() && commit.starts_with(path))
}
