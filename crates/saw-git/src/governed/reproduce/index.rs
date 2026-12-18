//! Writes the command's index into the copy, and the tree the copy's files make.

use std::fs::{self, File, FileTimes};
use std::io;
use std::path::Path;

use super::super::listings::{IndexEntries, index_lines, zero_id};
use super::super::locate::Location;
use super::super::{fed, naming_the_index, output_of, succeeded};
use crate::calls::{ADD_EVERY_FILE_IN_A_COPY, UPDATE_INDEX_ENTRIES_IN_A_COPY, WRITE_TREE_IN_A_COPY};
use crate::{Git, Request};

/// Write the command's index into the copy: the files index with fresh file details and the
/// command's own conflicted entries, or the command's entries alone.
pub(super) fn load_index(git: &Git, location: &Location, work: &Path, bare: &Path, files_index: &Path, entries: &IndexEntries) -> bool {
    let index = bare.join("index");
    let paths: Vec<&Vec<u8>> = if location.writable && files_index.exists() {
        if copy_index(files_index, &index).is_err() {
            return false;
        }
        entries.iter().filter(|(_, found)| found.iter().any(|entry| entry.2 != b"0")).map(|(path, _)| path).collect()
    } else {
        entries.keys().collect()
    };
    let feed = index_lines(entries, paths, &zero_id(&location.object_format));
    feed.is_empty() || set_entries(git, work, &index, feed)
}

/// Set index entries in an index of the copy.
pub(super) fn set_entries(git: &Git, work: &Path, index: &Path, feed: Vec<u8>) -> bool {
    let env = naming_the_index(git, index);
    let mut request = fed(work, UPDATE_INDEX_ENTRIES_IN_A_COPY.call(), feed);
    request.env = Some(&env);
    succeeded(git, &request)
}

/// Record every file of the copy's working tree in a copy of the files index and write its tree.
/// Gives the tree, None when git could not write it.
pub fn tree_of_files(git: &Git, work: &Path, files_index: &Path, copy: &Path) -> Option<String> {
    let copied = if files_index.exists() {
        copy_index(files_index, copy)
    } else if copy.exists() {
        fs::remove_file(copy)
    } else {
        Ok(())
    };
    copied.ok()?;
    let env = naming_the_index(git, copy);
    let mut adding = Request::new(Some(work), ADD_EVERY_FILE_IN_A_COPY.call());
    adding.env = Some(&env);
    if !succeeded(git, &adding) {
        return None;
    }
    let mut writing = Request::new(Some(work), WRITE_TREE_IN_A_COPY.call());
    writing.env = Some(&env);
    let tree = String::from_utf8_lossy(&output_of(git, &writing)?).trim().to_string();
    (!tree.is_empty()).then_some(tree)
}

/// Copy an index file, keeping its times and permissions.
fn copy_index(source: &Path, target: &Path) -> io::Result<()> {
    fs::copy(source, target)?;
    let found = fs::metadata(source)?;
    let times = FileTimes::new().set_accessed(found.accessed()?).set_modified(found.modified()?);
    File::options().write(true).open(target)?.set_times(times)
}
