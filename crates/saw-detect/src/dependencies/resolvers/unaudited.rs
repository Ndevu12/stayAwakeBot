//! Names each manifest of a scanned project that asks for a package no file gives an exact version.

use std::collections::{HashMap, HashSet};

use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::matchers::{FilePath, Target};
use crate::tool_names::matches_in_any_case;

use super::declared::Declared;
use super::reading::read_whole;
use super::{LockfileError, RESOLVERS, ResolveError, Resolved, Resolver};

const VENDORED_FOLDERS: [&str; 11] =
    ["vendor", "third_party", "third-party", "Pods", "bower_components", ".pub-cache", "node_modules", "example", "examples", "testdata", "fixtures"];
/// The folder NuGet unpacks packages into, and where a JavaScript workspace keeps its own.
const PACKAGES_FOLDER: &str = "packages";

/// A manifest that asks for a package whose exact version is not known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnauditedManifest {
    pub path: String,
    /// Whether the manifest was read and asks for one.
    pub was_read: bool,
}

/// Split a path into its folder and its name.
pub(crate) fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

/// List a folder and each one above it, up to the scanned folder.
fn and_above(folder: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(folder), |folder| (!folder.is_empty()).then(|| split(folder).0))
}

/// Tell whether a folder belongs to the scanned project, not to a dependency kept inside it.
fn first_party(folder: &str, ecosystem: &str) -> bool {
    !folder.split('/').any(|part| VENDORED_FOLDERS.contains(&part) || (part == PACKAGES_FOLDER && ecosystem != "npm"))
}

fn is_manifest(resolver: &dyn Resolver, base: &str) -> bool {
    resolver.manifests().iter().any(|manifest| matches_in_any_case(base, manifest))
}

/// Tell whether a path is that of a lockfile of any ecosystem.
pub fn is_a_lockfile(path: &FilePath) -> bool {
    let (folder, base) = split(path.shown());
    RESOLVERS.iter().any(|resolver| resolver.is_lockfile(folder, base))
}

/// Tell whether a lockfile of the ecosystem sits in a manifest's folder or above it.
fn covers(resolver: &dyn Resolver, lockfile: &FilePath, manifest_folder: &str) -> bool {
    let (folder, base) = split(lockfile.shown());
    resolver.is_lockfile(folder, base) && and_above(manifest_folder).any(|above| above == folder)
}

/// Tell whether a path is that of a manifest one of these lockfiles covers.
pub fn is_covered_by(path: &FilePath, lockfiles: &[FilePath]) -> bool {
    let (folder, base) = split(path.shown());
    RESOLVERS.iter().any(|resolver| lockfiles.iter().any(|lockfile| covers(*resolver, lockfile, folder)) && is_manifest(*resolver, base))
}

/// Name each first-party manifest that asks for a package without an exact version, when no lockfile beside
/// it or above it gives one, from the folder and what its reader resolved there.
pub fn unaudited_manifests(target: &dyn Target, files: &[FilePath], resolver: &dyn Resolver, resolved: &Resolved) -> Result<Vec<UnauditedManifest>, ResolveError> {
    let is_manifest = |base: &str| is_manifest(resolver, base);
    let locked: HashSet<&str> = files.iter().map(|path| split(path.shown())).filter(|(folder, base)| resolver.is_lockfile(folder, base)).map(|(folder, _)| folder).collect();
    let wanting = |path: &&FilePath| {
        let (folder, base) = split(path.shown());
        is_manifest(base) && first_party(folder, resolver.ecosystem()) && !locked.contains(folder)
    };
    let manifests: Vec<&FilePath> = files.iter().filter(wanting).collect();
    if manifests.is_empty() {
        return Ok(Vec::new());
    }
    let declared = |path: &FilePath| resolver.declared(split(path.shown()).1, &read_whole(target, path)).map_err(|error: LockfileError| ResolveError::at(path, error));
    let read: Vec<(&FilePath, Declared)> = manifests.into_iter().map(|path| Ok((path, declared(path)?))).collect::<Result<_, ResolveError>>()?;
    let mut own_names: HashSet<SurrogateText> = read.iter().filter_map(|(_, manifest)| manifest.own_name.clone()).collect();
    for path in files.iter().filter(|path| is_manifest(split(path.shown()).1) && locked.contains(split(path.shown()).0)) {
        own_names.extend(declared(path)?.own_name);
    }
    let not_parsed: HashSet<&str> = resolved.not_parsed.iter().map(|path| split(path.shown()).0).collect();
    let beside: Vec<FilePath> = target.lockfiles_beside().into_iter().filter(|path| !files.contains(path)).collect();
    let mut given: HashMap<&str, HashSet<&SurrogateText>> = HashMap::new();
    for dependency in &resolved.dependencies {
        let (folder, base) = split(dependency.source_path.shown());
        if resolver.gives_versions_below(folder, base) {
            given.entry(folder).or_default().insert(&dependency.purl.name);
        }
    }
    let is_audited = |folder: &str, manifest: &Declared| match &manifest.without_version {
        _ if and_above(folder).any(|folder| not_parsed.contains(folder)) || beside.iter().any(|lockfile| covers(resolver, lockfile, folder)) => true,
        None => and_above(folder).any(|folder| locked.contains(folder) || given.contains_key(folder)),
        Some(packages) => packages.iter().all(|name| own_names.contains(name) || and_above(folder).any(|folder| given.get(folder).is_some_and(|given| given.contains(name)))),
    };
    let unaudited = read.iter().filter(|(path, manifest)| !is_audited(split(path.shown()).0, manifest));
    Ok(unaudited.map(|(path, manifest)| UnauditedManifest { path: path.shown().to_string(), was_read: manifest.without_version.is_some() }).collect())
}
