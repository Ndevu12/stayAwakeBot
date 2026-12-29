//! Tells a stored link that opens a file only the staged changes hold.

use saw_git::history::GitRepo;
use saw_git::history::reads::Entry;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::amend::history::stored_entry;

const LINK_MODE: &str = "120000";

/// Tell whether HEAD's entry at a path is a link to a file the index tracks and HEAD does not store.
pub fn opens_a_file_only_staged(objects: &GitRepo<'_>, path: &SurrogateText, entry: &Entry) -> bool {
    if entry.mode != LINK_MODE {
        return false;
    }
    let Some(target) = objects.blob_bytes(&entry.oid).and_then(|text| named_from_the_folder_of(path, &text)) else { return false };
    objects.tracks(&target) && matches!(stored_entry(objects, "HEAD", &target), Ok(None))
}

/// The repository path a link's text names from the link's folder, None when it leaves the repository, is not plain text,
/// or climbs out of a folder the text itself names.
fn named_from_the_folder_of(link: &SurrogateText, text: &[u8]) -> Option<SurrogateText> {
    let (link, target) = (link.as_str()?, std::str::from_utf8(text).ok()?);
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
