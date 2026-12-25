//! Where a package manager puts what it installs: the installed trees under a folder and the
//! package folders inside each, one answer for every caller that reads or clears them.

use std::cmp::Reverse;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Component, Path, PathBuf};

use saw_platform::files::path_text;
use saw_platform::files::presence::is_link;
use saw_platform::sandbox::paths::real_path;
use saw_platform::system_paths::{PurePath, existing_real_path};

use crate::tool_names::is_named;

/// The folder npm installs packages into.
pub const INSTALLED_DIR: &str = "node_modules";

const NOT_WALKED: [&str; 3] = [".git", ".hg", ".svn"];
const SAW_DIR: &str = ".saw";
const KEPT_COPIES_DIR: &str = "rollback";
const MAX_DEPTH: usize = 8;

/// Each package cache: the variable that moves it, its folder under the home folder, and the
/// folders under it that hold packages.
const PACKAGE_CACHES: [(&str, &str, &[&str]); 1] = [("PUB_CACHE", ".pub-cache", &["hosted", "git"])];

/// Tell whether a resolved path lies inside a package manager's install cache. Takes the path,
/// a reader of environment variables and the home folder, when known. Returns the answer.
pub fn in_dependency_cache(resolved: &Path, variable: &dyn Fn(&str) -> Option<OsString>, home: Option<&Path>) -> bool {
    for (name, default, subfolders) in PACKAGE_CACHES {
        let root = match (variable(name).filter(|value| !value.is_empty()), home) {
            (Some(moved), _) => PathBuf::from(moved),
            (None, Some(home)) => home.join(default),
            (None, None) => continue,
        };
        let root = real_path(&root);
        if subfolders.iter().any(|subfolder| resolved.starts_with(root.join(subfolder))) {
            return true;
        }
    }
    false
}

/// Tell whether a path is the folder an older fix keeps copies in, or inside it. Takes the path.
/// Returns the answer.
pub fn in_kept_copies(path: &Path) -> bool {
    let parts: Vec<Component> = path.components().collect();
    parts.windows(2).any(|pair| pair[0].as_os_str() == SAW_DIR && pair[1].as_os_str() == KEPT_COPIES_DIR)
}

fn is_real_directory(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|found| found.is_dir())
}

/// List a folder's entries in the order the file system gives. Takes the folder. Returns their
/// paths, or the error that stopped the listing.
fn listed(folder: &Path) -> std::io::Result<Vec<PathBuf>> {
    fs::read_dir(folder)?.map(|entry| entry.map(|entry| entry.path())).collect()
}

/// List a folder's entries sorted by name as Python sorts text. Takes the folder. Returns their
/// paths, or none when it cannot be listed.
fn sorted_children(folder: &Path) -> Vec<PathBuf> {
    let mut children = listed(folder).unwrap_or_default();
    children.sort_by_cached_key(|child| path_text(Path::new(child.file_name().unwrap_or_default())).code_points());
    children
}

fn name_of(path: &Path) -> &OsStr {
    path.file_name().unwrap_or_default()
}

/// Tell whether a folder's name is the installed folder's, in any letter case.
pub fn is_installed_dir_name(name: &OsStr) -> bool {
    name.to_str().is_some_and(|name| is_named(name, INSTALLED_DIR))
}

/// How a walk tells an installed folder by its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstalledDirName {
    /// Only the name npm writes.
    AsNpmWritesIt,
    /// The name in any letter case.
    InAnyCase,
}

impl InstalledDirName {
    fn matches(self, name: &OsStr) -> bool {
        match self {
            InstalledDirName::AsNpmWritesIt => name == INSTALLED_DIR,
            InstalledDirName::InAnyCase => is_installed_dir_name(name),
        }
    }
}

/// List the installed folders directly inside a folder, under any letter case, in name order.
fn installed_dirs_in(folder: &Path) -> Vec<PathBuf> {
    sorted_children(folder).into_iter().filter(|child| is_installed_dir_name(name_of(child))).collect()
}

fn name_starts_with(path: &Path, prefix: u8) -> bool {
    name_of(path).as_encoded_bytes().first() == Some(&prefix)
}

/// Find every installed tree under a folder. Takes the folder and, when given, a list to note each
/// folder that could not be listed. Returns the trees, deepest first, without entering a tree
/// already found, the folders version control keeps or an older fix's copies, and without following
/// a link.
pub fn installed_trees(root: &Path, unreadable: Option<&mut Vec<PathBuf>>, named: InstalledDirName) -> Vec<PathBuf> {
    let mut found = entries_met(root, unreadable, named, &|entry| named.matches(name_of(entry)));
    found.sort_by_key(|tree| Reverse(tree.components().count()));
    found
}

/// List the links under a folder, in the folders `installed_trees` walks, the trees themselves left out.
pub fn links_beside_installed_trees(root: &Path) -> Vec<PathBuf> {
    entries_met(root, None, InstalledDirName::AsNpmWritesIt, &|entry| name_of(entry) != INSTALLED_DIR && is_link(entry))
}

/// Walk a folder without following a link, giving each entry `wanted` picks, which is not entered.
fn entries_met(root: &Path, mut unreadable: Option<&mut Vec<PathBuf>>, named: InstalledDirName, wanted: &dyn Fn(&Path) -> bool) -> Vec<PathBuf> {
    let mut found = Vec::new();
    if in_kept_copies(root) {
        return found;
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(here) = stack.pop() {
        let Ok(entries) = listed(&here) else {
            if let Some(unreadable) = unreadable.as_deref_mut() {
                unreadable.push(here);
            }
            continue;
        };
        for entry in entries {
            let name = name_of(&entry);
            if wanted(&entry) {
                found.push(entry);
            } else if !named.matches(name) && !NOT_WALKED.iter().any(|skipped| name == *skipped) && is_real_directory(&entry) && !in_kept_copies(&entry) {
                stack.push(entry);
            }
        }
    }
    found
}

/// Find the real folder a link leaves a root for. Takes the path and the root. Returns that
/// folder, or None when the path is not a link, the link stays inside the root, or it cannot be
/// resolved.
pub fn linked_outside(path: &Path, root: &Path) -> Option<PathBuf> {
    if !fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_symlink()) {
        return None;
    }
    let real = existing_real_path(path).ok()?;
    let inside = PurePath::new(&path_text(&real).code_points()).relative_to(&PurePath::new(&path_text(&real_path(root)).code_points()));
    inside.is_none().then_some(real)
}

/// List the package folders at the top of a tree that are links to an install outside a root.
/// Takes the tree and the root. Returns each such folder, a scoped one included, in the order the
/// file system gives.
pub fn outside_package_links(tree: &Path, root: &Path) -> Vec<PathBuf> {
    let mut links = Vec::new();
    for entry in listed(tree).unwrap_or_default() {
        if name_starts_with(&entry, b'.') {
            continue;
        }
        if name_starts_with(&entry, b'@') {
            let Ok(children) = listed(&entry) else { continue };
            links.extend(children.into_iter().filter(|child| linked_outside(child, root).is_some()));
            continue;
        }
        if linked_outside(&entry, root).is_some() {
            links.push(entry);
        }
    }
    links
}

/// Find every package folder inside one installed tree, whatever its layout. Takes the tree and
/// how deep the walk already is. Returns each package's folder in name order: laid out flat, under
/// a scope, nested inside another package, or held in a store the top level only links to.
pub fn package_dirs(tree: &Path, depth: usize) -> Vec<PathBuf> {
    let mut found = Vec::new();
    if depth > MAX_DEPTH {
        return found;
    }
    for entry in sorted_children(tree) {
        if !is_real_directory(&entry) {
            continue;
        }
        if name_starts_with(&entry, b'.') {
            for held in sorted_children(&entry) {
                for tree in installed_dirs_in(&held) {
                    found.extend(package_dirs(&tree, depth + 1));
                }
            }
            continue;
        }
        if name_starts_with(&entry, b'@') {
            for scoped in sorted_children(&entry) {
                if is_real_directory(&scoped) {
                    let nested = nested_packages(&scoped, depth);
                    found.push(scoped);
                    found.extend(nested);
                }
            }
            continue;
        }
        let nested = nested_packages(&entry, depth);
        found.push(entry);
        found.extend(nested);
    }
    found
}

/// Find the packages installed inside a package's own installed folders.
fn nested_packages(package: &Path, depth: usize) -> Vec<PathBuf> {
    installed_dirs_in(package).iter().flat_map(|tree| package_dirs(tree, depth + 1)).collect()
}
