//! Finds the state a package manager or a build wrote under a checkout, and deletes it.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use saw_detect::dependencies::installed::layout::{INSTALLED_DIR, InstalledDirName, installed_trees, links_beside_installed_trees};
use saw_platform::files::{is_reached_directly, is_safe_write_target, path_of_text};
use saw_platform::files::presence::is_link;
use saw_platform::sandbox::paths::real_path_or_as_written;

use saw_utils::encodings::surrogate_text::SurrogateText;

use super::kept::{holds_a_kept_path, kept_by_operator};

/// The resolver files a package manager writes beside an installed tree, sorted.
const DERIVED_FILES: [&str; 3] = [".pnp.cjs", ".pnp.data.json", ".pnp.loader.mjs"];
/// The tool folder whose named entries are a package manager's, and those entries, sorted.
const ONLY_THESE_INSIDE: (&str, [&str; 3]) = (".yarn", ["cache", "install-state.gz", "unplugged"]);
/// The generated trees a run clears at the top of a checkout, sorted.
const BUILD_OUTPUTS: [&str; 4] = [".next", "build", "dist", "out"];

/// List the generated trees at the top of a checkout a run clears, each by the name the disk lists, leaving the kept ones.
pub fn build_output_dirs(root: &Path, keep: &[SurrogateText]) -> Vec<PathBuf> {
    let listed: BTreeSet<OsString> = fs::read_dir(root).into_iter().flatten().flatten().map(|entry| entry.file_name()).collect();
    BUILD_OUTPUTS
        .iter()
        .filter(|name| listed.contains(OsStr::new(name)))
        .map(|name| root.join(name))
        .filter(|path| !kept_by_operator(path, root, keep))
        .filter(|path| is_link(path) || (path.is_dir() && is_safe_write_target(path, root)))
        .collect()
}

/// Remove a tree's untracked paths and the tracked ones a reader confirms, adding each that stays to `left`.
pub fn remove_generated(
    tree: &Path,
    root: &Path,
    tracked: &[SurrogateText],
    keep: &[SurrogateText],
    confirms: Option<&dyn Fn(&Path) -> bool>,
    mut left: Option<&mut Vec<PathBuf>>,
) -> io::Result<bool> {
    let kept: Vec<PathBuf> = if confirms.is_some() {
        tracked.iter().filter_map(path_of_text).map(|path| root.join(path)).collect()
    } else {
        Vec::new()
    };
    if is_link(tree) || (kept.is_empty() && keep.is_empty()) {
        return remove_derived(tree, root);
    }
    let mut inside = Vec::new();
    descendants(tree, &mut inside);
    inside.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
    for path in inside {
        if kept_by_operator(&path, root, keep) || holds_a_kept_path(&path, root, keep) {
            continue;
        }
        if kept.iter().any(|tracked| tracked.starts_with(&path))
            && !(path.is_file() && confirms.is_some_and(|confirms| confirms(&path)))
        {
            continue;
        }
        if !remove_derived(&path, root)?
            && still_there(&path)
            && let Some(left) = left.as_deref_mut()
            && !left.iter().any(|named| named.starts_with(&path))
        {
            left.push(path);
        }
    }
    if fs::read_dir(tree).is_ok_and(|mut entries| entries.next().is_none()) {
        remove_derived(tree, root)?;
    }
    Ok(!tree.exists())
}

/// List the installed trees, caches and resolver files under a checkout, deepest first, leaving the kept ones.
pub fn derived_paths(root: &Path, unreadable: &mut Vec<PathBuf>, keep: &[SurrogateText]) -> Vec<PathBuf> {
    let trees = installed_trees(root, Some(unreadable), InstalledDirName::AsNpmWritesIt);
    let holders: BTreeSet<PathBuf> = std::iter::once(root.to_path_buf())
        .chain(
            trees
                .iter()
                .filter_map(|tree| tree.parent().map(Path::to_path_buf)),
        )
        .collect();
    let mut found: BTreeSet<PathBuf> = trees.into_iter().collect();
    for holder in holders {
        found.extend(
            DERIVED_FILES
                .iter()
                .map(|name| holder.join(name))
                .filter(|path| path.exists()),
        );
        let (tool, held) = ONLY_THESE_INSIDE;
        found.extend(
            held.iter()
                .map(|name| holder.join(tool).join(name))
                .filter(|path| path.exists()),
        );
    }
    let mut found: Vec<PathBuf> = found
        .into_iter()
        .filter(|path| !kept_by_operator(path, root, keep))
        .collect();
    found.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
    found
}

/// List what a run would clear were it not behind a link: a linked lockfile `clears` picks, and what a linked folder outside the root holds at its top.
pub fn installed_behind_links(root: &Path, lockfiles: &[&str], clears: &dyn Fn(&Path) -> bool, keep: &[SurrogateText]) -> Vec<PathBuf> {
    let (tool, held) = ONLY_THESE_INSIDE;
    let mut found = Vec::new();
    let lockfile_at = |path: &Path| lockfiles.iter().any(|name| path.file_name().is_some_and(|file| file == *name)) && path.strip_prefix(root).is_ok_and(clears);
    let inside = real_path_or_as_written(root);
    for link in links_beside_installed_trees(root) {
        let place = real_path_or_as_written(&link);
        let met_at_its_own_place = place.starts_with(&inside) && (link.is_dir() || place.file_name() == link.file_name());
        if met_at_its_own_place {
            continue;
        }
        if link.is_dir() {
            found.extend(lockfiles.iter().map(|name| link.join(name)).filter(|path| lockfile_at(path)));
            if still_there(&link.join(INSTALLED_DIR)) {
                found.extend([INSTALLED_DIR].iter().chain(&DERIVED_FILES).map(|name| link.join(name)));
                found.extend(held.iter().map(|name| link.join(tool).join(name)));
            }
        } else if lockfile_at(&link) {
            found.push(link);
        }
    }
    found.retain(|path| (path.is_file() || path.is_dir()) && !kept_by_operator(path, root, keep));
    found.sort();
    found
}

/// Delete one piece of derived state inside the root, a link losing only the link, and tell whether it went.
pub fn remove_derived(path: &Path, root: &Path) -> io::Result<bool> {
    if is_link(path) {
        return Ok(is_reached_directly(path, root) && fs::remove_file(path).is_ok() && !is_link(path));
    }
    if !path.exists() || !is_safe_write_target(path, root) {
        return Ok(false);
    }
    if path.is_dir() {
        fs::remove_dir_all(path)?
    } else {
        fs::remove_file(path)?
    }
    Ok(!path.exists())
}

/// Tell whether all a tree holds is what the operator asked to keep.
pub(super) fn only_kept_is_left(tree: &Path, root: &Path, keep: &[SurrogateText]) -> bool {
    let kept = |path: &Path| kept_by_operator(path, root, keep);
    let holds_kept = |path: &Path| holds_a_kept_path(path, root, keep);
    let mut inside = Vec::new();
    descendants(tree, &mut inside);
    kept(tree) || (holds_kept(tree) && inside.iter().all(|path| kept(path) || holds_kept(path)))
}

/// Tell whether anything, a broken link included, is still at a path after a removal.
pub(super) fn still_there(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// Add every path under a folder, without following a link, to the list.
fn descendants(folder: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(folder) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let real_folder = entry.file_type().is_ok_and(|kind| kind.is_dir());
        found.push(path.clone());
        if real_folder {
            descendants(&path, found);
        }
    }
}
