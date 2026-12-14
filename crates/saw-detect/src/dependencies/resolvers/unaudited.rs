//! Names the ecosystems a scanned project declares but leaves without a lockfile to audit.

use crate::matchers::FilePath;
use crate::matchers::base::name_matches;

use super::Resolver;

const VENDORED_FOLDERS: [&str; 12] =
    ["vendor", "third_party", "third-party", "Pods", "bower_components", ".pub-cache", "node_modules", "packages", "example", "examples", "testdata", "fixtures"];

/// Tell whether a file belongs to the scanned project rather than a dependency kept inside it. Takes
/// its relative path. Returns the answer.
fn first_party(path: &str) -> bool {
    let mut folders: Vec<&str> = path.split('/').collect();
    folders.pop();
    !folders.iter().any(|folder| VENDORED_FOLDERS.contains(folder))
}

/// Name each ecosystem a first-party manifest declares while its reader resolved no package. Takes
/// the folder's files, the package types resolved and the readers. Returns each ecosystem with its
/// label, in the order the files show them.
pub fn unaudited_ecosystems(files: &[FilePath], resolved: &[&str], resolvers: &[&dyn Resolver]) -> Vec<(String, String)> {
    let mut wanted: Vec<(&str, &str, &[&str])> = Vec::new();
    for resolver in resolvers {
        let (ecosystem, label, manifests) = (resolver.ecosystem(), resolver.label(), resolver.manifests());
        if label.is_empty() || manifests.is_empty() || resolved.contains(&ecosystem) {
            continue;
        }
        match wanted.iter_mut().find(|(wanted, _, _)| *wanted == ecosystem) {
            Some(entry) => *entry = (ecosystem, label, manifests),
            None => wanted.push((ecosystem, label, manifests)),
        }
    }
    let mut found = Vec::new();
    for path in files {
        if wanted.is_empty() {
            break;
        }
        if !first_party(path.shown()) {
            continue;
        }
        let base = path.shown().rsplit('/').next().unwrap_or_default();
        wanted.retain(|(ecosystem, label, manifests)| {
            let declared = manifests.iter().any(|manifest| name_matches(base, manifest));
            if declared {
                found.push((ecosystem.to_string(), label.to_string()));
            }
            !declared
        });
    }
    found
}
