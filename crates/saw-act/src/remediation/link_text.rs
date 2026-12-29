//! Reads the repository path a link's text names.

use saw_utils::encodings::surrogate_text::SurrogateText;

/// The repository path a link's text names from the link's folder, None when it leaves the repository, is not plain text,
/// or climbs out of a folder the text itself names.
pub fn path_a_link_names(link: &SurrogateText, target: &str) -> Option<SurrogateText> {
    let link = link.as_str()?;
    if target.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = link.split('/').collect();
    parts.pop();
    let mut named_by_the_text = false;
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." if named_by_the_text => return None,
            ".." => _ = parts.pop()?,
            named => {
                parts.push(named);
                named_by_the_text = true;
            }
        }
    }
    (!parts.is_empty()).then(|| SurrogateText::from(parts.join("/")))
}
