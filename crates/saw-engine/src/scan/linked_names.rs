//! Names the files of a checkout that a link gives another name.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use saw_detect::tool_names::files_tools_read;
use saw_git::history::reads::SYMLINK_MODE;
use saw_git::repository_queries::RepositoryQueries;
use saw_git::working_tree::listed_entries::{Entries, entries_in_the_index};
use saw_platform::files::{links_on_the_way, path_of_text, path_text, with_every_folder_there};
use saw_platform::sandbox::paths::real_path;
use saw_utils::git_paths::composed_path;

use crate::examiner::folder::FilesThroughLinks;

/// Add to the files of a checkout each name a link gives one of them. None when the links could not be listed.
pub fn with_names_through_links(queries: &RepositoryQueries<'_>, root: &Path, files: BTreeSet<PathBuf>) -> Option<BTreeSet<PathBuf>> {
    let real_root = real_path(root);
    let places: BTreeSet<String> = files.iter().map(|name| one_spelling(&real_root.join(name))).collect();
    let named = names_through_links(queries, root, &mut FilesThroughLinks::below(root))?.into_iter();
    let named: Vec<PathBuf> = named.filter(|name| places_on_the_way(&real_root.join(name)).iter().any(|place| places.contains(&one_spelling(place)))).collect();
    Some(files.into_iter().chain(named).collect())
}

/// List the files tools read in a checkout that a folder in it holds, each by the name a tool opens: through a link, or in the folder itself where that is a tool's own. None when the links could not be listed.
pub fn names_tools_read_in(queries: &RepositoryQueries<'_>, root: &Path, folder: &Path) -> Option<Vec<PathBuf>> {
    let (real_root, real_folder) = (real_path(root), real_path(folder));
    let mut listing = FilesThroughLinks::below(root);
    let held = one_spelling(&real_folder);
    let is_held = |name: &PathBuf| places_on_the_way(&real_root.join(name)).iter().any(|place| Path::new(&one_spelling(place)).starts_with(&held));
    let mut names: Vec<PathBuf> = names_through_links(queries, root, &mut listing)?.into_iter().filter(is_held).collect();
    if let Ok(place) = real_folder.strip_prefix(&real_root) {
        names.extend(listing.of(place).ok()?);
    }
    Some(names)
}

/// List each name a link of a checkout gives a file a tool reads.
fn names_through_links(queries: &RepositoryQueries<'_>, root: &Path, listing: &mut FilesThroughLinks) -> Option<Vec<PathBuf>> {
    let stored = entries_in_the_index(queries)?;
    let mut links = links_where_tools_read(root, &stored);
    links.extend(stored.iter().filter(|(_, listed)| listed.iter().any(|(mode, _)| mode == SYMLINK_MODE)).filter_map(|(name, _)| path_of_text(name)));
    let mut named = Vec::new();
    for link in links {
        let read_through_it = listing.of(&link).ok()?;
        if with_every_folder_there(&root.join(&link)).is_dir() {
            named.extend(read_through_it);
        } else {
            named.push(link);
        }
    }
    Some(named)
}

/// List each link on the way to a place, and where the place ends.
fn places_on_the_way(place: &Path) -> Vec<PathBuf> {
    let mut places = links_on_the_way(place, &|at| fs::read_link(at).ok());
    places.push(real_path(place));
    places
}

/// Write a place the same way for every spelling a disk takes for it.
fn one_spelling(place: &Path) -> String {
    composed_path(&path_text(place).as_replaced_str(), true)
}

/// List the links that stand where a tool reads a folder or a file, tracked or not, in each folder that holds a stored path.
fn links_where_tools_read(root: &Path, stored: &Entries) -> BTreeSet<PathBuf> {
    let mut folders = BTreeSet::from([PathBuf::new()]);
    for path in stored.keys().filter_map(path_of_text) {
        let new = path.ancestors().skip(1).take_while(|folder| !folders.contains(*folder)).map(Path::to_path_buf).collect::<Vec<_>>();
        folders.extend(new);
    }
    let is_a_link = |path: &PathBuf| root.join(path).symlink_metadata().is_ok_and(|found| found.is_symlink());
    let mut links = BTreeSet::new();
    for folder in &folders {
        for (tool_folder, names) in files_tools_read() {
            let place = folder.join(tool_folder);
            if is_a_link(&place) {
                links.insert(place);
            } else if root.join(&place).is_dir() {
                links.extend(names.iter().map(|name| place.join(name)).filter(is_a_link));
            }
        }
    }
    links
}
