//! Names the files of a checkout that a link gives another name.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use saw_detect::tool_names::files_tools_read;
use saw_git::history::reads::SYMLINK_MODE;
use saw_git::repository_queries::RepositoryQueries;
use saw_git::working_tree::listed_entries::{Entries, entries_in_the_index};
use saw_platform::files::{links_on_the_way, path_of_text, path_text};
use saw_platform::sandbox::paths::real_path;
use saw_utils::git_paths::composed_path;

use crate::examiner::folder::FilesThroughLinks;

/// Add to the files of a checkout each name a link gives one of them. None when the links could not be listed.
pub fn with_names_through_links(queries: &RepositoryQueries<'_>, root: &Path, files: BTreeSet<PathBuf>) -> Option<BTreeSet<PathBuf>> {
    let stored = entries_in_the_index(queries)?;
    let mut links = links_where_tools_read(root, &stored);
    links.extend(stored.iter().filter(|(_, listed)| listed.iter().any(|(mode, _)| mode == SYMLINK_MODE)).filter_map(|(name, _)| path_of_text(name)));
    let mut listing = FilesThroughLinks::below(root);
    let mut named = Vec::new();
    for link in links {
        let read_through_it = listing.of(&link).ok()?;
        if root.join(&link).is_dir() {
            named.extend(read_through_it);
        } else {
            named.push(link);
        }
    }
    let real_root = real_path(root);
    let key = |place: &Path| composed_path(&path_text(place).as_replaced_str(), true);
    let places: BTreeSet<String> = files.iter().map(|name| key(&real_root.join(name))).collect();
    named.retain(|name| {
        let place = real_root.join(name);
        let mut links = links_on_the_way(&place, &|at| fs::read_link(at).ok()).into_iter();
        links.any(|link| places.contains(&key(&link))) || places.contains(&key(&real_path(&place)))
    });
    Some(files.into_iter().chain(named).collect())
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
