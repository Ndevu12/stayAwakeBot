//! Reads the files around a repository's hooks for its fingerprint: every file under a folder,
//! links recorded as links and never followed, and the hook managers' own files.

use std::cell::Cell;
use std::ffi::OsStr;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::OnceLock;

use saw_utils::json::reading::loads;
use sha2::{Digest, Sha256};

use super::hex;
use crate::folder_guard::paths;

const TREE: &str = "tree";
const TREE_LINK: &str = "tree-link";
const MANAGER: &str = "manager";
const MANAGER_LINK: &str = "manager-link";
const ABSENT: &str = "absent";
const PACKAGE: &str = "package.json";
const MOST_FILES: usize = 2000;
const NOT_A_FILE: &str = "not-a-file";
const MANAGERS_FILE: &str = include_str!("../../../../../src/stayawake/lib/data/git_hook_managers.json");

/// One file read: its path from where the reading started, whether it is a link, and the sha256 of
/// a file, or a link's target and the sha256 of what it points to.
pub(super) type Read = (String, bool, String);

/// What hook managers run or read: file patterns, and the package.json keys they read.
struct HookManagers {
    files: Vec<String>,
    package_keys: Vec<String>,
}

fn hook_managers() -> &'static HookManagers {
    static READ: OnceLock<HookManagers> = OnceLock::new();
    READ.get_or_init(|| {
        let table = loads(MANAGERS_FILE).expect("saw's hook manager files");
        let texts = |key: &str| -> Vec<String> {
            let listed = table.get(key).expect("saw's hook manager files name each list");
            listed.as_list().expect("saw's hook manager lists").iter().filter_map(|item| item.as_text().map(String::from)).collect()
        };
        HookManagers { files: texts("files"), package_keys: texts("package_keys") }
    })
}

/// List every file under a folder in byte order, links recorded and never followed, or say why a
/// file could not be read.
pub(super) fn walk(folder: &Path, budget: &Cell<usize>) -> Result<Vec<Read>, String> {
    let mut found = Vec::new();
    for name in sorted_names(folder)? {
        found.extend(read_path(&folder.join(&name), &name.to_string_lossy(), budget)?);
    }
    Ok(found)
}

/// List a folder's names in byte order, none for a folder that is not there.
fn sorted_names(folder: &Path) -> Result<Vec<std::ffi::OsString>, String> {
    let listing = match fs::read_dir(folder) {
        Ok(listing) => listing,
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => return Ok(Vec::new()),
        Err(error) => return Err(format!("{} could not be read: {error}", folder.display())),
    };
    let mut names = Vec::new();
    for child in listing {
        names.push(child.map_err(|error| format!("{} could not be read: {error}", folder.display()))?.file_name());
    }
    names.sort_by(|one, other| name_bytes(one).cmp(&name_bytes(other)));
    Ok(names)
}

/// Read one path: a link by its target and the sha256 of the file it points to, joined by a NUL, a
/// folder by every file under it, a file by its sha256, and nothing else.
fn read_path(path: &Path, rel: &str, budget: &Cell<usize>) -> Result<Vec<Read>, String> {
    let unreadable = |error: std::io::Error| format!("{} could not be read: {error}", path.display());
    let found = match fs::symlink_metadata(path) {
        Ok(found) => found,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(unreadable(error)),
    };
    if found.file_type().is_symlink() {
        count_one(budget, path)?;
        let target = fs::read_link(path).map_err(unreadable)?;
        let contents = match fs::metadata(path) {
            Ok(pointed) if pointed.is_file() => hex(&Sha256::digest(&fs::read(path).map_err(unreadable)?)),
            _ => NOT_A_FILE.to_string(),
        };
        return Ok(vec![(rel.to_string(), true, format!("{}\0{contents}", target.to_string_lossy()))]);
    }
    if found.is_dir() {
        return Ok(walk(path, budget)?.into_iter().map(|(inner, link, value)| (format!("{rel}/{inner}"), link, value)).collect());
    }
    if !found.is_file() {
        return Ok(Vec::new());
    }
    count_one(budget, path)?;
    let bytes = fs::read(path).map_err(unreadable)?;
    Ok(vec![(rel.to_string(), false, hex(&Sha256::digest(&bytes)))])
}

fn count_one(budget: &Cell<usize>, path: &Path) -> Result<(), String> {
    budget.set(budget.get() + 1);
    if budget.get() > MOST_FILES {
        return Err(format!("more than {MOST_FILES} files lie around {}", path.display()));
    }
    Ok(())
}

/// List every file under the working tree's top folder holding the hooks folder `core.hooksPath`
/// names, when it lies inside the working tree and outside the git directory.
pub(super) fn tree_holding_the_hooks(folder: Option<&Path>, top: &Path, common_dir: &Path, budget: &Cell<usize>) -> Result<Vec<Vec<String>>, String> {
    let Some(folder) = folder.filter(|folder| !paths::real_path(folder).starts_with(paths::real_path(common_dir))) else {
        return Ok(Vec::new());
    };
    let Ok(inside) = paths::real_path(folder).strip_prefix(paths::real_path(top)).map(Path::to_path_buf) else { return Ok(Vec::new()) };
    let Some(first) = inside.components().next() else {
        return Err(format!("the hooks folder is the whole working tree of {}", top.display()));
    };
    let first = first.as_os_str().to_string_lossy().into_owned();
    Ok(walk(&top.join(&first), budget)?
        .into_iter()
        .map(|(rel, link, value)| vec![if link { TREE_LINK } else { TREE }.into(), format!("{first}/{rel}"), value])
        .collect())
}

/// List the hook managers' own files in a working tree, each pattern no file matches recorded as
/// absent, and package.json when it holds a key a hook manager reads.
pub(super) fn manager_files(top: &Path, budget: &Cell<usize>) -> Result<Vec<Vec<String>>, String> {
    let managers = hook_managers();
    let mut found = Vec::new();
    for pattern in &managers.files {
        let matched = matching(top, pattern, budget)?;
        if matched.is_empty() {
            found.push(vec![ABSENT.into(), pattern.clone()]);
        }
        found.extend(matched.into_iter().map(|(rel, link, value)| vec![if link { MANAGER_LINK } else { MANAGER }.into(), rel, value]));
    }
    let package = top.join(PACKAGE);
    let contents = match fs::read(&package) {
        Ok(contents) => contents,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            found.push(vec![ABSENT.into(), PACKAGE.into()]);
            return Ok(found);
        }
        Err(error) => return Err(format!("{} could not be read: {error}", package.display())),
    };
    let parsed = std::str::from_utf8(&contents).ok().and_then(|text| loads(text).ok());
    let without_keys = parsed.as_ref().and_then(|value| value.as_map())
        .is_some_and(|object| !managers.package_keys.iter().any(|key| object.iter().any(|(name, _)| name.as_text() == Some(key.as_str()))));
    found.push(match without_keys {
        true => vec![ABSENT.into(), PACKAGE.into()],
        false => vec![MANAGER.into(), PACKAGE.into(), hex(&Sha256::digest(&contents))],
    });
    Ok(found)
}

/// List the files a hook manager pattern matches in a working tree, a matched folder by every file
/// under it, each path from the top.
fn matching(top: &Path, pattern: &str, budget: &Cell<usize>) -> Result<Vec<Read>, String> {
    let named_up_to = pattern.find('*').map_or(pattern, |star| &pattern[..star]);
    let base = named_up_to.rfind('/').map_or("", |slash| &named_up_to[..slash]);
    let wanted = if base.is_empty() { pattern } else { &pattern[base.len() + 1..] };
    let folder = if base.is_empty() { top.to_path_buf() } else { top.join(base) };
    let mut found = Vec::new();
    for name in sorted_names(&folder)? {
        let shown = name.to_string_lossy().into_owned();
        if glob_matches(wanted, &shown) {
            let rel = if base.is_empty() { shown } else { format!("{base}/{shown}") };
            found.extend(read_path(&folder.join(&name), &rel, budget)?);
        }
    }
    Ok(found)
}

/// Tell whether a name matches a pattern whose only wildcard is `*`, ASCII letters in either case.
fn glob_matches(pattern: &str, name: &str) -> bool {
    let (pattern, name) = (pattern.to_ascii_lowercase(), name.to_ascii_lowercase());
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == name;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if !name.starts_with(first) || !name.ends_with(last) || name.len() < first.len() + last.len() {
        return false;
    }
    let end = name.len() - last.len();
    let mut at = first.len();
    for middle in &parts[1..parts.len() - 1] {
        match name.get(at..end).and_then(|rest| rest.find(middle)) {
            Some(found) => at += found + middle.len(),
            None => return false,
        }
    }
    true
}

/// Give a file name's bytes in the order names are sorted in.
#[cfg(unix)]
fn name_bytes(name: &OsStr) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    name.as_bytes().to_vec()
}

/// Give a file name's bytes in the order names are sorted in.
#[cfg(not(unix))]
fn name_bytes(name: &OsStr) -> Vec<u8> {
    name.to_string_lossy().into_owned().into_bytes()
}
