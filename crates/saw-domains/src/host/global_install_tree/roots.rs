//! Names every folder `npm install -g` writes packages into on this host, however Node was
//! installed: the prefixes npm's configuration names, one per version a Node version manager keeps,
//! and Node's own install prefixes.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::files::{Follow, path_of_text, path_text, read_regular};
use saw_platform::search_paths::variable;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::path_variables::expanded_variables;
use saw_utils::patterns::{Pattern, PatternError};
use saw_utils::posix_paths::PurePosixPath;
use saw_utils::program_text::decoded_text;
use saw_utils::windows_paths::{PureWindowsPath, lowered};

use crate::host::host_artifacts::{HostFacts, npm_prefix_roots, usable_prefix};

const PREFIX_LINE: &str = r"(?m)^\s*prefix\s*=\s*(.+?)\s*$";

/// Each Node version manager's variable and where it keeps a prefix per installed version, under
/// the home folder. `*` is the version.
const MANAGED_PREFIXES: [(&str, &[&str]); 3] = [
    ("NVM_DIR", &[".nvm", "versions", "node", "*"]),
    ("VOLTA_HOME", &[".volta", "tools", "image", "node", "*"]),
    ("FNM_DIR", &[".fnm", "node-versions", "*", "installation"]),
];

/// Where a prefix keeps its global packages: Windows' layout, then Unix's.
const PACKAGE_FOLDERS: [&[&str]; 2] = [&["node_modules"], &["lib", "node_modules"]];

/// List every folder a global install writes packages into on this host. Both layouts are asked of
/// every prefix: the system a path was written for is not always the one reading it. Takes
/// the host's facts and whether a location is held by a saw control. Returns the folders that exist
/// and that no control holds, each once, in the order their prefixes are named, or why a
/// configuration file could not be searched.
pub fn global_module_roots(host: &HostFacts, held_by_us: &dyn Fn(&Path) -> bool) -> Result<Vec<PathBuf>, PatternError> {
    let mut prefixes = declared_prefixes(host)?;
    prefixes.extend(managed_prefixes(host));
    prefixes.extend(npm_prefix_roots(host));
    let mut seen = HashSet::new();
    let mut roots = Vec::new();
    for prefix in prefixes {
        for leaf in PACKAGE_FOLDERS {
            let root = pathlib_form(&leaf.iter().fold(prefix.clone(), |path, part| path.join(part)), host.windows);
            if seen.contains(&same_path_key(&root, host.windows)) {
                continue;
            }
            if root.is_dir() && !held_by_us(&root) {
                seen.insert(same_path_key(&root, host.windows));
                roots.push(root);
            }
        }
    }
    Ok(roots)
}

/// Read one variable by this system's rules for names. Takes the host's facts and the name.
/// Returns its value, or none when it is unset.
fn named<'h>(host: &'h HostFacts, name: &str) -> Option<&'h str> {
    variable(host.environment.variables(), name)
}

/// List the prefixes npm's own configuration names, in the precedence npm documents: the
/// environment first, then the per-user file. Takes the host's facts. Returns them, or why the
/// file could not be searched.
fn declared_prefixes(host: &HostFacts) -> Result<Vec<PathBuf>, PatternError> {
    let mut prefixes: Vec<PathBuf> = named(host, "npm_config_prefix").filter(|raw| usable_prefix(raw, host.windows)).map(PathBuf::from).into_iter().collect();
    let user_file = named(host, "NPM_CONFIG_USERCONFIG").filter(|named| !named.is_empty()).map_or_else(|| host.home.join(".npmrc"), PathBuf::from);
    prefixes.extend(prefix_from_npmrc(&user_file, host)?);
    Ok(prefixes)
}

/// Read the `prefix=` an npm configuration file sets. Takes the file and the host's facts. Returns
/// the prefix, none when the file cannot be read or sets no usable one, or why it could not be
/// searched.
fn prefix_from_npmrc(file: &Path, host: &HostFacts) -> Result<Option<PathBuf>, PatternError> {
    let Ok(bytes) = read_regular(file, u64::MAX, Follow::Links, None) else { return Ok(None) };
    let text = decoded_text(&bytes);
    let Some(found) = Pattern::new(PREFIX_LINE)?.search(&text)? else { return Ok(None) };
    let value_of = |name: &str| named(host, name).map(String::from);
    let raw = expanded_variables(found.group(1).unwrap_or_default(), &value_of, host.windows)?;
    Ok(usable_prefix(&raw, host.windows).then(|| PathBuf::from(raw)))
}

/// List the prefixes a Node version manager owns, one per installed version: a payload under a
/// version that is not current is still read. Both the location the environment
/// names and the default one are read: naming another location does not remove what is already
/// installed at the default. Takes the host's facts. Returns them.
fn managed_prefixes(host: &HostFacts) -> Vec<PathBuf> {
    let mut prefixes = Vec::new();
    for (name, parts) in MANAGED_PREFIXES {
        let mut bases = vec![host.home.join(parts[0])];
        bases.extend(named(host, name).filter(|named| !named.is_empty()).map(PathBuf::from));
        for base in bases {
            prefixes.extend(versions_under(&pathlib_form(&base, host.windows), &parts[1..], host.windows));
        }
    }
    prefixes
}

/// List the folders a pattern with one `*` part names under a base. Takes the base, the pattern's
/// parts and whether Windows' rules apply. Returns the folders that exist, in the order of the
/// part `*` stands for, without case on Windows.
fn versions_under(base: &Path, pattern: &[&str], windows: bool) -> Vec<PathBuf> {
    let star = pattern.iter().position(|part| *part == "*").unwrap_or(pattern.len());
    let folder = pattern[..star].iter().fold(base.to_path_buf(), |path, part| path.join(part));
    let Ok(entries) = fs::read_dir(&folder) else { return Vec::new() };
    let mut names: Vec<PathBuf> = entries.filter_map(Result::ok).map(|entry| PathBuf::from(entry.file_name())).collect();
    names.sort_by_cached_key(|name| same_text_key(&path_text(name).code_points(), windows));
    names
        .into_iter()
        .map(|name| pattern.iter().skip(star + 1).fold(folder.join(name), |path, part| path.join(part)))
        .filter(|path| path.is_dir())
        .collect()
}

/// Write a path as Python's `pathlib` writes it: empty and `.` parts dropped, and on Windows each
/// separator a backslash. Takes the path and whether Windows' rules apply. Returns it.
fn pathlib_form(path: &Path, windows: bool) -> PathBuf {
    let points = path_text(path).code_points();
    let written = if windows { PureWindowsPath::new(&points).text() } else { PurePosixPath::new(&points).text() };
    path_of_text(&SurrogateText::from_code_points(written)).unwrap_or_else(|| path.to_path_buf())
}

/// Give the key two paths share when `pathlib` counts them the same path. Takes the path and
/// whether Windows' rules apply. Returns the key.
fn same_path_key(path: &Path, windows: bool) -> Vec<u32> {
    same_text_key(&path_text(path).code_points(), windows)
}

/// Give the key two texts share when `pathlib` counts them the same, without case on Windows.
/// Takes the text and whether Windows' rules apply. Returns the key.
fn same_text_key(points: &[u32], windows: bool) -> Vec<u32> {
    if windows { lowered(points) } else { points.to_vec() }
}
