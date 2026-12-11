//! Names a folder's files for the matchers.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

/// The names of a folder's files, each with the exact path of the file when its name is not text.
#[derive(Debug, Default)]
pub struct Names {
    pub listed: Vec<String>,
    pub exact: HashMap<String, PathBuf>,
    pub shared: Vec<String>,
}

impl Names {
    /// List a folder's files. Takes their paths relative to the root, in walk order. Returns their
    /// names, the exact path behind each name that is not text, and each name written alike for more
    /// than one file.
    pub fn of(paths: Vec<PathBuf>) -> Names {
        let named: Vec<(String, bool, PathBuf)> = paths
            .into_iter()
            .map(|path| {
                let (name, is_text) = name_of(&path);
                (name, is_text, path)
            })
            .collect();
        let mut files_named: HashMap<&str, usize> = HashMap::new();
        for (name, _, _) in &named {
            *files_named.entry(name).or_default() += 1;
        }
        let mut names = Names::default();
        for (name, is_text, path) in &named {
            if files_named[name.as_str()] > 1 {
                if !names.shared.contains(name) {
                    names.shared.push(name.clone());
                    names.listed.push(name.clone());
                }
                continue;
            }
            if !is_text {
                names.exact.insert(name.clone(), path.clone());
            }
            names.listed.push(name.clone());
        }
        names
    }
}

/// Name a relative path, its parts joined by `/`. Takes the path. Returns the name and whether it
/// is the path's exact text.
pub fn name_of(path: &Path) -> (String, bool) {
    let mut parts = Vec::new();
    let mut is_text = true;
    for part in path.components() {
        let written = match part {
            Component::Normal(part) => part.to_str().map(str::to_string).unwrap_or_else(|| {
                is_text = false;
                part.to_string_lossy().into_owned()
            }),
            Component::RootDir => String::new(),
            other => other.as_os_str().to_string_lossy().into_owned(),
        };
        parts.push(written);
    }
    (parts.join("/"), is_text)
}
