//! Names the places this check looks: every folder Node loads a global module from, and the host's
//! temporary folders.

use std::collections::HashSet;
use std::path::{MAIN_SEPARATOR_STR, Path, PathBuf};

use saw_platform::files::path_text;
use saw_platform::files::presence::canonical_id;
use saw_platform::os_text::os_text;
use saw_utils::posix_paths::normalised;
use saw_utils::windows_paths;

use super::HostFacts;
use crate::host::models::SCRATCH_ROOTS;

const DECLARED_PREFIXES: [&str; 3] = ["PREFIX", "NODE_PREFIX", "npm_config_prefix"];
const WINDOWS_PREFIX_ROOTS: [&str; 4] = ["APPDATA", "ProgramFiles", "ProgramW6432", "LOCALAPPDATA"];
const POSIX_PREFIX_ROOTS: [&str; 4] = ["/usr/local", "/usr", "/opt/homebrew", "/opt/local"];

/// List every folder Node loads a global module from on this host: the two in the home folder, then
/// `lib/node` under each install prefix. Takes the host's facts. Returns them, each place once, in
/// the order of their names.
pub fn global_folders(host: &HostFacts) -> Vec<PathBuf> {
    let mut folders = vec![host.home.join(".node_modules"), host.home.join(".node_libraries")];
    folders.extend(npm_prefix_roots(host).into_iter().map(|root| root.join("lib").join("node")));
    distinct_folders(folders)
}

/// List this host's temporary folders. Takes the host's facts. Returns them, each place once, in
/// the order of their names.
pub fn temp_folders(host: &HostFacts) -> Vec<PathBuf> {
    let mut folders = vec![host.shared_temp_folder.clone(), host.temp_folder.clone()];
    folders.extend(host.other_shared_temp_folders.iter().cloned());
    distinct_folders(folders)
}

/// Name the machine-wide temporary folder every account shares on a real host.
pub fn shared_temp_folder() -> PathBuf {
    PathBuf::from(format!("{MAIN_SEPARATOR_STR}tmp"))
}

/// Name the other machine-wide temporary folders on a real host that is not Windows: the one kept
/// past a restart and the one held in memory.
pub fn other_shared_temp_folders() -> Vec<PathBuf> {
    let others = SCRATCH_ROOTS.iter().filter(|root| **root != "/tmp" && !cfg!(windows));
    others.map(PathBuf::from).collect()
}

/// Name the folders Node is installed under on a real host that is not Windows.
pub fn posix_install_prefixes() -> Vec<PathBuf> {
    POSIX_PREFIX_ROOTS.iter().map(PathBuf::from).collect()
}

/// Write a path as main writes it in a finding. Takes the path. Returns the text.
pub fn shown(path: &Path) -> String {
    path.display().to_string()
}

pub fn npm_prefix_roots(host: &HostFacts) -> Vec<PathBuf> {
    let env = &host.environment;
    let mut roots: Vec<PathBuf> = DECLARED_PREFIXES
        .iter()
        .filter_map(|name| env.os_value(name))
        .filter(|raw| usable_prefix(&os_text(raw).code_points(), host.windows))
        .map(PathBuf::from)
        .collect();
    if host.windows {
        for name in WINDOWS_PREFIX_ROOTS {
            if let Some(root) = env.untrimmed_path(name) {
                roots.push(root.join("npm"));
                roots.push(root.join("nodejs"));
            }
        }
    } else {
        roots.extend(host.posix_install_prefixes.iter().cloned());
    }
    roots
}

/// Tell whether a declared prefix may be acted on: absolute and already written in its normal form.
/// Takes the prefix as Python's text, its code points, and whether the rules are Windows'. Returns
/// the answer.
pub fn usable_prefix(points: &[u32], windows: bool) -> bool {
    if points.iter().all(|point| char::from_u32(*point).is_some_and(char::is_whitespace)) {
        return false;
    }
    if windows {
        return windows_paths::is_absolute(points) && windows_paths::normalised(points) == points;
    }
    points.first() == Some(&u32::from('/')) && normalised(points) == points
}

/// Keep one path per real folder, then put them in the order of their names.
fn distinct_folders(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut kept: Vec<PathBuf> = paths.into_iter().filter(|path| seen.insert(canonical_id(path))).collect();
    kept.sort_by_key(|path| path_text(path).code_points());
    kept
}
