//! Deletes what a confirmed infection leaves installed in a checkout: its trees, builds and lockfiles.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use saw_detect::tool_names::is_named;
use saw_engine::examiner::folder::Folder;
use saw_engine::policy::ScanOptions;
use saw_engine::policy::coverage::{Coverage, FolderReading};
use saw_platform::env::{BUILDKITE, CIRCLECI, Environment, GITHUB_ACTIONS, GITLAB_CI, RUNNER_OS};
use saw_platform::files::presence::{anything_at, is_link};
use saw_platform::files::{is_reached_directly, is_safe_write_target, path_of_text, path_text};
use saw_platform::sandbox::paths::real_path_or_as_written;

use saw_utils::encodings::surrogate_text::SurrogateText;

use super::Report;
use super::kept::{holds_a_kept_path, kept_by_operator, kept_paths, unmatched_keep};
use super::removal::{
    build_output_dirs, derived_paths, installed_behind_links, only_kept_is_left, remove_derived, remove_generated, still_there,
};

/// The lockfiles a package manager writes.
const LOCKFILES: [&str; 7] = [
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
    "deno.lock",
];

/// Tell whether this process runs on a CI runner, where the lockfile stays.
pub fn lockfile_stays(env: &Environment) -> bool {
    env.is_ci() || env.any_set(&[GITHUB_ACTIONS, GITLAB_CI, CIRCLECI, BUILDKITE, RUNNER_OS])
}

/// Remove the installed trees, generated outputs and lockfiles of a confirmed infection.
pub fn remove_installed(
    root: &Path,
    remove_lockfiles: bool,
    lockfile_roots: &[PathBuf],
    keep: &[SurrogateText],
) -> io::Result<Report> {
    remove_confirmed(root, keep, remove_lockfiles, lockfile_roots)
}

/// Delete what a confirmed infection leaves inside a checkout, each generated tree whole and nothing copied aside.
pub fn remove_confirmed(
    root: &Path,
    keep: &[SurrogateText],
    remove_lockfiles: bool,
    lockfile_roots: &[PathBuf],
) -> io::Result<Report> {
    let mut report = Report::default();
    if !root.is_dir() {
        return Ok(report);
    }
    report.operator_kept = kept_paths(root, keep)
        .iter()
        .filter(|kept| kept.is_dir())
        .map(|kept| shown_relative(kept, root))
        .collect();
    report.keep_unmatched = unmatched_keep(root, keep);
    let mut unreadable = Vec::new();
    let (direct, linked): (Vec<PathBuf>, Vec<PathBuf>) =
        derived_paths(root, &mut unreadable, keep).into_iter().partition(|path| is_reached_directly(path, root));
    let mut linked: Vec<(PathBuf, PathBuf)> = linked.into_iter().map(|path| (real_path_or_as_written(&path), path)).collect();
    let lockfiles: &[&str] = if remove_lockfiles { &LOCKFILES } else { &[] };
    let proofs: Vec<&Path> = if lockfile_roots.is_empty() { vec![root] } else { lockfile_roots.iter().map(PathBuf::as_path).collect() };
    let mut behind_links = installed_behind_links(root, lockfiles, &|lockfile| proofs.iter().any(|proof| carries_lockfile(proof, lockfile)), keep);
    for path in direct {
        if holds_a_kept_path(&path, root, keep) {
            let mut left = Vec::new();
            remove_generated(&path, root, &[], keep, None, Some(&mut left))?;
            report.removed_trees += usize::from(left.is_empty());
            report.not_removed.extend(left);
        } else if remove_derived(&path, root)? {
            report.removed_trees += 1;
        } else if still_there(&path) {
            report.not_removed.push(path);
        }
    }
    report.unreadable.extend(unreadable);
    for build in build_output_dirs(root, keep) {
        if remove_generated(&build, root, &[], keep, None, None)? {
            report.removed_builds.push(
                build
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
            );
        } else if still_there(&build) {
            report.not_removed.push(build);
        }
    }
    report.not_removed.retain(|path| still_there(path));
    if remove_lockfiles {
        for proof in &proofs {
            report.removed_lockfiles.extend(remove_lockfiles_from(root, proof, keep, &mut behind_links)?);
        }
        report.removed_a_lockfile_of_the_checkout = report.removed_lockfiles.iter().any(|lockfile| lockfile.starts_with(root));
    }
    linked.extend(behind_links.into_iter().filter(|path| path.exists()).map(|path| (real_path_or_as_written(&path), path)));
    for (place, path) in linked.iter().filter(|(place, _)| still_there(place) && !only_kept_is_left(place, root, keep)) {
        let named = match path.strip_prefix(root) {
            Ok(relative) if still_there(path) => path_text(relative),
            _ => shown_relative(place, root),
        };
        if !report.behind_a_link.contains(&named) {
            report.behind_a_link.push(named);
        }
    }
    Ok(report)
}

/// Delete the lockfiles a tree carries, leaving the kept folders.
pub fn remove_lockfiles_of(tree: &Path, keep: &[SurrogateText]) -> io::Result<Vec<PathBuf>> {
    remove_lockfiles_from(tree, tree, keep, &mut Vec::new())
}

/// List the lockfiles a checkout carries that a write may reach, without reading any of them.
pub fn lockfiles_under(root: &Path) -> Vec<PathBuf> {
    let folder = Folder::new(
        root.to_path_buf(),
        path_text(root),
        None,
        &ScanOptions::default(),
    );
    let mut found: Vec<PathBuf> = Vec::new();
    for name in folder.files() {
        let Some(path) = path_of_text(name.exact()).map(|relative| root.join(relative)) else {
            continue;
        };
        let lockfile = path
            .file_name()
            .and_then(|file| file.to_str())
            .is_some_and(|file| LOCKFILES.iter().any(|known| is_named(file, known)));
        if !lockfile
            || is_link(&path)
            || !path.is_file()
            || !is_safe_write_target(&path, root)
            || found.contains(&path)
        {
            continue;
        }
        found.push(path);
    }
    found
}

/// Tell whether a tree carries a lockfile at a path, a link included, outside the folders a reading leaves out.
fn carries_lockfile(tree: &Path, lockfile: &Path) -> bool {
    let folder = lockfile.parent().unwrap_or(Path::new(""));
    Coverage::by_name(&ScanOptions::default()).folder(folder, "") == FolderReading::Read && anything_at(&tree.join(lockfile))
}

/// Delete each lockfile `proof` carries, there and at the same place under `root`, leaving the kept folders and adding each one behind a link to `behind_links`.
fn remove_lockfiles_from(root: &Path, proof: &Path, keep: &[SurrogateText], behind_links: &mut Vec<PathBuf>) -> io::Result<Vec<PathBuf>> {
    let mut removed = Vec::new();
    for lockfile in lockfiles_under(proof) {
        let same_place = match relative_resolved(&lockfile, proof) {
            Some(relative) => root.join(relative),
            None => root.join(lockfile.file_name().unwrap_or_default()),
        };
        let mut places = vec![lockfile.clone()];
        if same_place != lockfile {
            places.push(same_place);
        }
        for live in places {
            if !live.is_file() || !is_listed_by_its_name(&live) || kept_by_operator(&live, root, keep) {
                continue;
            }
            if is_link(&live) || !is_safe_write_target(&live, if live != lockfile { root } else { proof }) {
                behind_links.push(live);
                continue;
            }
            fs::remove_file(&live)?;
            removed.push(live);
        }
    }
    Ok(removed)
}

/// Tell whether the folder of a file lists it under this name. A folder that cannot be listed counts as listing it.
fn is_listed_by_its_name(path: &Path) -> bool {
    let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else { return true };
    fs::read_dir(folder).map_or(true, |entries| entries.flatten().any(|entry| entry.file_name() == name))
}

/// Give a path relative to the root, both with their links followed, or None when it lies elsewhere.
fn relative_resolved(path: &Path, root: &Path) -> Option<PathBuf> {
    real_path_or_as_written(path)
        .strip_prefix(real_path_or_as_written(root))
        .ok()
        .map(Path::to_path_buf)
}

/// Show a kept folder relative to the root, or whole when it lies elsewhere.
fn shown_relative(path: &Path, root: &Path) -> SurrogateText {
    let relative = relative_resolved(path, root).unwrap_or_else(|| path.to_path_buf());
    if relative.as_os_str().is_empty() { SurrogateText::from(".") } else { path_text(&relative) }
}
