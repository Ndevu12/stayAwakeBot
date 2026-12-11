//! Finds the package another sits directly inside, where pnpm stores that parent, so a package
//! its parent ships in its own tarball is told apart from one no lockfile accounts for.

use std::collections::HashMap;

use saw_utils::posix_paths::code_points;

use crate::dependencies::installed::InstalledPackage;

use super::lockfiles::is_empty;

const MANIFEST_SUFFIX: &str = "/package.json";
const PNPM_STORE: &str = "/node_modules/.pnpm/";
const INSTALLED_DIR: &str = "/node_modules/";

/// Find the installed package a package sits directly inside, in that package's own
/// `node_modules`, where the parent is where pnpm stores it. Takes the package and the installed
/// packages by path. Returns the parent, or None.
pub(super) fn bundling_parent<'a>(package: &InstalledPackage, by_path: &HashMap<Vec<u32>, &'a InstalledPackage>) -> Option<&'a InstalledPackage> {
    let path = package.path.code_points();
    let folder = without_suffix(&path, &code_points(MANIFEST_SUFFIX))?;
    let mut inside = code_points(INSTALLED_DIR);
    inside.extend(package.name.code_points());
    let mut parent_path = without_suffix(folder, &inside)?.to_vec();
    parent_path.extend(code_points(MANIFEST_SUFFIX));
    by_path.get(&parent_path).copied().filter(|parent| stored_by_pnpm(parent))
}

/// Tell whether a package sits where pnpm stores that name at that version, so its folder, not
/// only its manifest, says what it is. Takes the package. Returns the answer.
fn stored_by_pnpm(package: &InstalledPackage) -> bool {
    let Some(version) = package.version.as_ref().filter(|version| !is_empty(version)) else { return false };
    let path = package.path.code_points();
    let mut placed = vec![u32::from('/')];
    placed.extend_from_slice(without_suffix(&path, &code_points(MANIFEST_SUFFIX)).unwrap_or(&path));
    let rest = after_last(&placed, &code_points(PNPM_STORE));
    let (entry, name) = split_first(rest, &code_points(INSTALLED_DIR));
    let mut held: Vec<u32> = package.name.code_points().into_iter().map(|point| if point == u32::from('/') { u32::from('+') } else { point }).collect();
    held.push(u32::from('@'));
    held.extend(version.code_points());
    let after_held = entry.get(held.len()..).unwrap_or_default();
    !rest.is_empty()
        && name == package.name.code_points()
        && entry.starts_with(&held)
        && after_held.first().is_none_or(|next| *next == u32::from('_') || *next == u32::from('('))
}

/// Cut a suffix off a path. Takes the path and the suffix. Returns the rest, or None when the path
/// does not end with it.
fn without_suffix<'a>(path: &'a [u32], suffix: &[u32]) -> Option<&'a [u32]> {
    path.strip_suffix(suffix)
}

/// Take what follows the last place a separator appears, as `str.rpartition` does. Takes the text
/// and the separator. Returns the rest, the whole text when the separator is absent.
fn after_last<'a>(text: &'a [u32], separator: &[u32]) -> &'a [u32] {
    (0..=text.len().saturating_sub(separator.len())).rev().find(|at| text[*at..].starts_with(separator)).map_or(text, |at| &text[at + separator.len()..])
}

/// Split text at the first place a separator appears, as `str.partition` does. Takes the text
/// and the separator. Returns what comes before and after it, the whole text and nothing when the
/// separator is absent.
fn split_first<'a>(text: &'a [u32], separator: &[u32]) -> (&'a [u32], &'a [u32]) {
    match (0..=text.len().saturating_sub(separator.len())).find(|at| text[*at..].starts_with(separator)) {
        Some(at) => (&text[..at], &text[at + separator.len()..]),
        None => (text, &[]),
    }
}
