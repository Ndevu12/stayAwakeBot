//! Names the files of a checkout that a link gives another name.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use saw_git::Git;
use saw_git::history::reads::SYMLINK_MODE;
use saw_git::working_tree::listed_entries::index_entries;
use saw_platform::files::{links_on_the_way, path_of_text, path_text};
use saw_platform::sandbox::paths::real_path;
use saw_utils::git_paths::composed_path;

use crate::examiner::folder::files_a_tool_reads;

/// Add to the changed files of a checkout each name a tracked link gives one of them. None when git could not list the links.
pub fn with_names_through_links(git: &Git, root: &Path, changed: BTreeSet<PathBuf>) -> Option<BTreeSet<PathBuf>> {
    let real_root = real_path(root);
    let key = |place: &Path| composed_path(&path_text(place).as_replaced_str(), true);
    let changed_places: BTreeSet<String> = changed.iter().map(|name| key(&real_root.join(name))).collect();
    let leads_to_a_change = |name: &PathBuf| {
        let place = real_root.join(name);
        let mut links = links_on_the_way(&place, &|at| fs::read_link(at).ok()).into_iter();
        links.any(|link| changed_places.contains(&key(&link))) || changed_places.contains(&key(&real_path(&place)))
    };
    let mut named = Vec::new();
    for (name, listed) in index_entries(git, root)? {
        let Some(link) = path_of_text(&name).filter(|_| listed.iter().any(|(mode, _)| mode == SYMLINK_MODE)) else { continue };
        if root.join(&link).is_dir() {
            named.extend(files_a_tool_reads(root, &link).ok()?);
        } else {
            named.push(link);
        }
    }
    named.retain(leads_to_a_change);
    Some(changed.into_iter().chain(named).collect())
}
