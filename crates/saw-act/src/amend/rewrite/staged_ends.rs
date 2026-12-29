//! Tells a stored link that opens a file only the staged changes hold.

use saw_git::history::GitRepo;
use saw_git::history::reads::{Entry, SYMLINK_MODE};
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::amend::history::stored_entry;
use crate::remediation::link_text::path_a_link_names;

/// Tell whether HEAD's entry at a path is a link to a file the index tracks and HEAD does not store.
pub fn opens_a_file_only_staged(objects: &GitRepo<'_>, path: &SurrogateText, entry: &Entry) -> bool {
    if entry.mode != SYMLINK_MODE {
        return false;
    }
    let named = objects.blob_bytes(&entry.oid).and_then(|text| String::from_utf8(text).ok()).and_then(|text| path_a_link_names(path, &text));
    let Some(target) = named else { return false };
    objects.tracks(&target) && matches!(stored_entry(objects, "HEAD", &target), Ok(None))
}
