//! Reads npm's installed trees: every package folder under each `node_modules`, grouped by the
//! install it belongs to.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use saw_platform::files::{path_of_text, path_text};
use saw_platform::sandbox::paths::real_path;
use saw_platform::system_paths::folder_part;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::layout::{INSTALLED_DIR, InstalledDirName, installed_trees, linked_outside, outside_package_links, package_dirs};
use super::manifest::read_manifest;
use super::npm_entries::entry_files;
use super::owners::{folder_of, holding_install, project_of};
use super::source_walk::SourceWalk;
use super::{InstalledError, InstalledPackage, InstalledTree, Installation, ScanPlace, text_of_code_points};
use crate::matchers::npm_manifest::NPM_LIFECYCLE_KEYS;

/// npm's installed trees.
pub struct NpmInstalledTree;

impl NpmInstalledTree {
    /// Read the packages in folders not read yet. Takes the folders, the folders already read and
    /// the scanned folder. Returns the packages, or the error main lets through.
    fn packages(&self, folders: Vec<PathBuf>, seen: &mut HashSet<PathBuf>, place: &ScanPlace) -> Result<Vec<InstalledPackage>, InstalledError> {
        let mut packages = Vec::new();
        for folder in folders {
            if seen.insert(folder.clone()) {
                packages.extend(package_in(&folder, place)?);
            }
        }
        Ok(packages)
    }
}

/// Read the package a folder holds. Takes the folder and the scanned folder. Returns the package,
/// None when its manifest is missing, not an object or names no package, or the error main lets
/// through.
fn package_in(folder: &Path, place: &ScanPlace) -> Result<Option<InstalledPackage>, InstalledError> {
    let manifest_path = folder.join("package.json");
    let Some(manifest) = read_manifest(&manifest_path)? else { return Ok(None) };
    let Some(name) = manifest.get("name").and_then(|name| name.to_surrogate_text()) else { return Ok(None) };
    let hooks = match manifest.get("scripts") {
        Some(scripts @ Value::Map(_)) => {
            let declared: Vec<(&'static str, SurrogateText)> =
                NPM_LIFECYCLE_KEYS.iter().filter_map(|key| Some((*key, scripts.get(key)?.to_surrogate_text()?))).collect();
            (!declared.is_empty()).then_some(declared)
        }
        _ => None,
    };
    let path = place.relative_text(&manifest_path).ok_or_else(|| InstalledError::NotUnderRoot { path: path_text(&manifest_path) })?;
    Ok(Some(InstalledPackage {
        ecosystem: "npm",
        name,
        version: manifest.get("version").and_then(|version| version.to_surrogate_text()),
        path,
        hooks,
        entries: entry_files(&manifest, folder, place)?,
    }))
}

impl InstalledTree for NpmInstalledTree {
    fn ecosystem(&self) -> &'static str {
        "npm"
    }

    fn installed_dir(&self) -> Option<&'static str> {
        Some(INSTALLED_DIR)
    }

    fn read(&self, place: &ScanPlace) -> Result<Vec<InstalledPackage>, InstalledError> {
        Ok(self.installations(place)?.into_iter().flat_map(|installation| installation.packages).collect())
    }

    fn installations(&self, place: &ScanPlace) -> Result<Vec<Installation>, InstalledError> {
        let mut seen = HashSet::new();
        let mut found = Vec::new();
        for tree in installed_trees(&place.scan_root, None, InstalledDirName::InAnyCase) {
            if let Some(real) = linked_outside(&tree, &place.scan_root) {
                let owner = project_of(&real);
                let folder = folder_of(&owner, &real);
                let packages = self.packages(package_dirs(&tree, 0), &mut seen, place)?;
                if !packages.is_empty() {
                    found.push(Installation { owner: Some(owner), folder: Some(folder), packages });
                }
                continue;
            }
            let packages = self.packages(package_dirs(&tree, 0), &mut seen, place)?;
            if !packages.is_empty() {
                found.push(Installation { owner: None, folder: None, packages });
            }
            let mut grouped: Vec<((PathBuf, SurrogateText), Vec<InstalledPackage>)> = Vec::new();
            for link in outside_package_links(&tree, &place.scan_root) {
                let install = holding_install(&real_path(&link));
                let owner = project_of(&install);
                let key = (owner.clone(), folder_of(&owner, &install));
                let linked = self.packages(vec![link], &mut seen, place)?;
                match grouped.iter_mut().find(|(known, _)| *known == key) {
                    Some((_, packages)) => packages.extend(linked),
                    None => grouped.push((key, linked)),
                }
            }
            for ((owner, folder), linked) in grouped {
                if !linked.is_empty() {
                    found.push(Installation { owner: Some(owner), folder: Some(folder), packages: linked });
                }
            }
        }
        Ok(found)
    }

    fn source_files<'a>(&'a self, place: &'a ScanPlace, package: &InstalledPackage, truncated: &'a mut bool) -> Box<dyn Iterator<Item = SurrogateText> + 'a> {
        let folder = text_of_code_points(&folder_part(&package.path.code_points()));
        match path_of_text(&folder) {
            Some(folder) => Box::new(SourceWalk::new(place.root.join(folder), place, truncated)),
            None => Box::new(std::iter::empty()),
        }
    }
}
