//! Reads which known-malicious packages the findings name in a manifest, and which manifests are clear of them.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use saw_detect::tool_names::is_named;
use saw_model::finding::Finding;
use saw_model::scan_report::dependency_actions::MALICIOUS;
use saw_platform::files::path_of_text;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::jsonc::load_jsonc;

use super::{DEPENDENCY_FIELDS, MANIFEST};

/// The versions of one known-malicious package the findings name, and the manifests that declare it, each sorted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeclaredPackage {
    pub versions: Vec<String>,
    pub manifests: Vec<SurrogateText>,
}

/// Collect the known-malicious packages the findings name in a manifest, by package name.
pub fn declared_malicious(findings: &[Finding]) -> BTreeMap<SurrogateText, DeclaredPackage> {
    let mut found: BTreeMap<SurrogateText, (BTreeSet<String>, BTreeSet<SurrogateText>)> = BTreeMap::new();
    for finding in findings {
        let Some(name) = finding.package_name.clone().filter(|name| !name.view().is_empty()) else { continue };
        if finding.dependency_state.as_deref() != Some(MALICIOUS) {
            continue;
        }
        if Path::new(&*finding.path.as_replaced_str()).file_name().is_none_or(|file| !file.to_str().is_some_and(|file| is_named(file, MANIFEST))) {
            continue;
        }
        let (versions, manifests) = found.entry(name).or_default();
        let package = finding.package.as_deref().unwrap_or_default();
        if let Some(at) = package.rfind('@').filter(|at| *at > 0) {
            versions.insert(package[at + 1..].to_string());
        }
        manifests.insert(finding.path.clone());
    }
    found
        .into_iter()
        .map(|(name, (versions, manifests))| {
            (name, DeclaredPackage { versions: versions.into_iter().collect(), manifests: manifests.into_iter().collect() })
        })
        .collect()
}

/// Map each manifest to the chosen packages found malicious in it.
pub fn dropping(findings: &[Finding], chosen: &BTreeSet<SurrogateText>) -> BTreeMap<SurrogateText, BTreeSet<SurrogateText>> {
    let mut within: BTreeMap<SurrogateText, BTreeSet<SurrogateText>> = BTreeMap::new();
    for (name, declared) in declared_malicious(findings) {
        if chosen.contains(&name) {
            for path in declared.manifests {
                within.entry(path).or_default().insert(name.clone());
            }
        }
    }
    within
}

/// Name the rewritten manifests that no longer declare any known-malicious package found in them, sorted.
pub fn manifests_cleared(root: &Path, findings: &[Finding], rewritten: &[SurrogateText]) -> Vec<SurrogateText> {
    let mut named: BTreeMap<SurrogateText, BTreeSet<SurrogateText>> = BTreeMap::new();
    for (name, declared) in declared_malicious(findings) {
        for path in declared.manifests {
            named.entry(path).or_default().insert(name.clone());
        }
    }
    let still_declares = |path: &SurrogateText, names| path_of_text(path).is_none_or(|path| declares(&root.join(path), names));
    let mut cleared: Vec<SurrogateText> =
        rewritten.iter().filter(|path| named.get(*path).is_some_and(|names| !still_declares(path, names))).cloned().collect();
    cleared.sort();
    cleared
}

/// Tell whether a manifest still declares any of the names, true when it cannot be read.
fn declares(path: &Path, names: &BTreeSet<SurrogateText>) -> bool {
    let Some(text) = std::fs::read(path).ok().and_then(|bytes| String::from_utf8(bytes).ok()) else { return true };
    let Ok(Some(data)) = load_jsonc(&text) else { return true };
    if data.as_map().is_none() {
        return true;
    }
    DEPENDENCY_FIELDS.iter().any(|field| {
        data.get(field).and_then(|deps| deps.as_map().cloned()).is_some_and(|deps| {
            deps.iter().any(|(name, _)| name.to_surrogate_text().is_some_and(|name| names.contains(&name)))
        })
    })
}
