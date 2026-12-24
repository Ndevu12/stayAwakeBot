//! Collects what the lockfiles of each folder list, and tells whether an installed package is one
//! a lockfile in or above its folder lists.

use std::collections::{HashMap, HashSet};

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::posix_paths::PurePosixPath;

use crate::dependencies::installed::InstalledPackage;
use crate::dependencies::resolvers::{ResolveError, Resolver, split};
use crate::matchers::{FilePath, Target};
use crate::matchers::dependency_audit::lockfiles_not_parsed::note_not_parsed;

/// A folder relative to the scanned folder, as code points.
type Folder = Vec<u32>;

/// What the lockfiles of each folder list.
#[derive(Debug, Default)]
pub(super) struct Lockfiles {
    /// Each folder mapped to the packages its lockfiles list and the versions they are listed at.
    listed: HashMap<Folder, HashMap<SurrogateText, HashSet<SurrogateText>>>,
    /// Each folder mapped to the locked packages that ship others inside their own tarball.
    bundled: HashMap<Folder, HashMap<(SurrogateText, SurrogateText), HashSet<SurrogateText>>>,
    /// Each lockfile read, in the order the target lists them.
    files: Vec<SurrogateText>,
}

impl Lockfiles {
    /// Read what each folder's lockfiles list. Takes the lockfile readers, the ecosystem whose
    /// readers run and the folder they read. Returns the lockfiles, or the error main raises
    /// reading one.
    pub(super) fn read(resolvers: &[&dyn Resolver], ecosystem: &str, target: &dyn Target) -> Result<Lockfiles, ResolveError> {
        let mut lockfiles = Lockfiles::default();
        for resolver in resolvers.iter().filter(|resolver| resolver.ecosystem() == ecosystem) {
            let is_lockfile = |path: &FilePath| {
                let (folder, base) = split(path.shown());
                resolver.is_lockfile(folder, base)
            };
            lockfiles.files.extend(target.files().iter().filter(|path| is_lockfile(path)).map(|path| path.exact().clone()));
            let resolved = resolver.resolve(target)?;
            note_not_parsed(target, &resolved.not_parsed);
            for dependency in resolved.dependencies {
                let versions = lockfiles.listed.entry(folder_of(dependency.source_path.exact())).or_default().entry(dependency.purl.name).or_default();
                versions.insert(dependency.purl.version);
            }
            for (lockfile, packages) in resolver.bundled(target)? {
                let held = lockfiles.bundled.entry(folder_of(lockfile.exact())).or_default();
                for (package, names) in packages {
                    held.entry(package).or_default().extend(names);
                }
            }
        }
        Ok(lockfiles)
    }

    /// Tell whether any lockfile lists a package. Returns the answer.
    pub(super) fn lists_any(&self) -> bool {
        !self.listed.is_empty()
    }

    /// Name the lockfiles in a package's folder or above it.
    pub(super) fn in_or_above<'l>(&'l self, folder: &'l [u32]) -> impl Iterator<Item = SurrogateText> + 'l {
        self.files.iter().filter(|lockfile| at_or_above(&folder_of(lockfile), folder)).cloned()
    }

    /// Tell whether a lockfile in or above a package's folder lists it at the version installed.
    /// Takes the package and its folder. Returns the answer; a package with no version counts as
    /// listed once its name is.
    pub(super) fn lists(&self, package: &InstalledPackage, folder: &[u32]) -> bool {
        let Some(versions) = self.versions_of(package, folder) else { return false };
        match &package.version {
            Some(version) if !is_empty(version) => versions.contains(version),
            _ => true,
        }
    }

    /// Name the versions the lockfiles in or above a package's folder list it at. Takes the
    /// package and its folder. Returns them, or None when none of those lockfiles lists it.
    pub(super) fn versions_of(&self, package: &InstalledPackage, folder: &[u32]) -> Option<HashSet<SurrogateText>> {
        let mut found: Option<HashSet<SurrogateText>> = None;
        for (listed_in, names) in &self.listed {
            if let Some(versions) = names.get(&package.name)
                && at_or_above(listed_in, folder)
            {
                found.get_or_insert_with(HashSet::new).extend(versions.iter().cloned());
            }
        }
        found
    }

    /// Tell whether a package is one its parent ships inside its own tarball: a lockfile in or
    /// above the folder names it as bundled by the parent at the version installed. Takes the
    /// installed parent, or None, the package's name and its folder. Returns the answer.
    pub(super) fn bundled_in(&self, parent: Option<&InstalledPackage>, name: &SurrogateText, folder: &[u32]) -> bool {
        let Some(parent) = parent else { return false };
        let Some(version) = parent.version.as_ref().filter(|version| !is_empty(version)) else { return false };
        let key = (parent.name.clone(), version.clone());
        self.bundled.iter().any(|(listed_in, held)| at_or_above(listed_in, folder) && held.get(&key).is_some_and(|names| names.contains(name)))
    }
}

/// Tell whether text is empty. Takes it. Returns the answer.
pub(super) fn is_empty(text: &SurrogateText) -> bool {
    text.as_str().is_some_and(str::is_empty)
}

/// Name the folder a lockfile sits in, as `PurePosixPath(path).parent` writes it. Takes the
/// lockfile's path. Returns the folder, `.` at the top.
fn folder_of(path: &SurrogateText) -> Folder {
    let parsed = PurePosixPath::new(&path.code_points());
    parsed.first_parts(parsed.parts().len().saturating_sub(1)).text()
}

/// Tell whether a folder is a package's folder or one above it. Takes both, relative to the
/// scanned folder. Returns the answer.
pub(super) fn at_or_above(folder: &[u32], here: &[u32]) -> bool {
    folder == [u32::from('.')] || here == folder || (here.len() > folder.len() && here.starts_with(folder) && here[folder.len()] == u32::from('/'))
}
