//! Names the places this check looks: every folder Node loads a global module from, and the host's
//! temporary folders.

use std::collections::HashSet;
use std::path::{MAIN_SEPARATOR_STR, Path, PathBuf};

use saw_platform::files::presence::canonical_id;
use saw_platform::search_paths::variable;
use saw_utils::posix_paths::{code_points, normalised};

use super::HostFacts;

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
    distinct_folders(vec![PathBuf::from(format!("{MAIN_SEPARATOR_STR}tmp")), host.temp_folder.clone()])
}

/// Write a path as main writes it in a finding. Takes the path. Returns the text.
pub fn shown(path: &Path) -> String {
    path.display().to_string()
}

fn npm_prefix_roots(host: &HostFacts) -> Vec<PathBuf> {
    let variables = host.environment.variables();
    let mut roots: Vec<PathBuf> = DECLARED_PREFIXES
        .iter()
        .filter_map(|name| variable(variables, name))
        .filter(|raw| usable_prefix(raw, host.windows))
        .map(PathBuf::from)
        .collect();
    if host.windows {
        for name in WINDOWS_PREFIX_ROOTS {
            if let Some(root) = variable(variables, name).filter(|root| !root.is_empty()) {
                roots.push(Path::new(root).join("npm"));
                roots.push(Path::new(root).join("nodejs"));
            }
        }
    } else {
        roots.extend(POSIX_PREFIX_ROOTS.iter().map(PathBuf::from));
    }
    roots
}

/// Tell whether a declared prefix may be acted on: absolute and already written in its normal form.
fn usable_prefix(raw: &str, windows: bool) -> bool {
    if raw.trim().is_empty() {
        return false;
    }
    if windows {
        return windows_normal_and_absolute(raw);
    }
    let points = code_points(raw);
    raw.starts_with('/') && normalised(&points) == points
}

/// Tell whether a Windows path is absolute and equal to what `ntpath.normpath` makes of it.
fn windows_normal_and_absolute(raw: &str) -> bool {
    if raw.contains('/') {
        return false;
    }
    let rest = if let Some(unc) = raw.strip_prefix("\\\\") {
        let mut parts = unc.splitn(3, '\\');
        let (server, share, rest) = (parts.next(), parts.next(), parts.next());
        if server.is_none_or(str::is_empty) || share.is_none_or(str::is_empty) {
            return false;
        }
        match rest {
            None => return true,
            Some(rest) => rest,
        }
    } else if raw.get(1..3) == Some(":\\") {
        &raw[3..]
    } else {
        return false;
    };
    rest.is_empty() || rest.split('\\').all(|part| !part.is_empty() && part != "." && part != "..")
}

/// Keep one path per real folder, then put them in the order of their names.
fn distinct_folders(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut kept: Vec<PathBuf> = paths.into_iter().filter(|path| seen.insert(canonical_id(path))).collect();
    kept.sort_by_key(|path| shown(path));
    kept
}
