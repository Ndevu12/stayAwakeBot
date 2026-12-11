//! Names a folder's files for the matchers.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use saw_utils::encodings::surrogate_text::SurrogateText;

/// The names of a folder's files, each with the exact path of the file, and of each folder holding
/// one, when its name is not text.
#[derive(Debug, Default)]
pub struct Names {
    pub listed: Vec<String>,
    pub exact: HashMap<String, PathBuf>,
    pub folders: HashMap<String, Option<PathBuf>>,
    pub shared: Vec<String>,
    pub in_folders_alike: Vec<String>,
    pub unnameable: Vec<String>,
}

/// How a name is read.
#[derive(Debug, PartialEq, Eq)]
pub enum Resolved {
    /// By this exact path, relative to the root.
    Exact(PathBuf),
    /// By the name as written.
    AsWritten,
    /// Not at all: the name was recorded as unread when it was listed.
    Recorded,
    /// Not at all: the name lies under a folder written alike for more than one folder, and is not
    /// listed.
    WrittenAlike,
}

impl Names {
    /// List the files a walk found. Takes their paths relative to the root, in walk order. Returns
    /// their names, the exact path behind each name that is not text, and each name written alike
    /// for more than one file.
    pub fn of(paths: Vec<PathBuf>) -> Names {
        Names::collect(paths.into_iter().map(|path| (exact_name(&path), Some(path))).collect())
    }

    /// List the files a reading is narrowed to. Takes their exact names, relative to the root.
    /// Returns their names as given, the exact path behind each name that is not text, each name
    /// written alike for more than one file, and each name no file can have.
    pub fn given(names: Vec<SurrogateText>) -> Names {
        Names::collect(
            names
                .into_iter()
                .map(|name| {
                    let path = path_of_name(&name);
                    (name, path)
                })
                .collect(),
        )
    }

    fn collect(entries: Vec<(SurrogateText, Option<PathBuf>)>) -> Names {
        let mut written_alike: HashMap<String, HashSet<&SurrogateText>> = HashMap::new();
        for (exact, _) in &entries {
            written_alike.entry(exact.with_surrogates_replaced()).or_default().insert(exact);
        }
        let mut names = Names::default();
        for (exact, path) in &entries {
            let name = exact.with_surrogates_replaced();
            if let Some(path) = path {
                names.note_folders(&name, path);
            }
            if written_alike[&name].len() > 1 {
                if !names.shared.contains(&name) {
                    names.shared.push(name.clone());
                    names.listed.push(name);
                }
                continue;
            }
            match path {
                None => names.unnameable.push(name.clone()),
                Some(path) if exact.as_str().is_none() => {
                    names.exact.insert(name.clone(), path.clone());
                }
                Some(_) => {}
            }
            names.listed.push(name);
        }
        names.set_apart_names_in_folders_alike();
        names
    }

    fn set_apart_names_in_folders_alike(&mut self) {
        for name in &self.listed {
            if matches!(self.folder_of(name), Some((_, None))) && !self.shared.contains(name) && !self.in_folders_alike.contains(name) {
                self.in_folders_alike.push(name.clone());
            }
        }
        for name in &self.in_folders_alike {
            self.exact.remove(name);
        }
    }

    /// Resolve a listed name, or a name built from a listed one. Takes the name. Returns how it is
    /// read.
    pub fn resolve(&self, name: &str) -> Resolved {
        if self.shared.iter().chain(&self.in_folders_alike).chain(&self.unnameable).any(|listed| listed == name) {
            return Resolved::Recorded;
        }
        let folder = self.folder_of(name);
        if let Some((_, None)) = folder {
            return Resolved::WrittenAlike;
        }
        if let Some(path) = self.exact.get(name) {
            return Resolved::Exact(path.clone());
        }
        match folder {
            Some((written, Some(path))) => Resolved::Exact(path.join(&name[written.len() + 1..])),
            _ => Resolved::AsWritten,
        }
    }

    /// Find the deepest folder written with U+FFFD that holds a name. Takes the name. Returns the
    /// folder as written and its exact path, None for a folder written alike for more than one.
    fn folder_of<'a>(&'a self, name: &'a str) -> Option<(&'a str, &'a Option<PathBuf>)> {
        let mut rest = name;
        while let Some((folder, _)) = rest.rsplit_once('/') {
            if let Some(path) = self.folders.get(folder) {
                return Some((folder, path));
            }
            rest = folder;
        }
        None
    }

    fn note_folders(&mut self, name: &str, path: &Path) {
        if !name.contains('\u{fffd}') {
            return;
        }
        for folder in path.ancestors().skip(1).take_while(|folder| !folder.as_os_str().is_empty()) {
            let written = exact_name(folder).with_surrogates_replaced();
            if !written.contains('\u{fffd}') {
                return;
            }
            match self.folders.entry(written) {
                Entry::Vacant(entry) => {
                    entry.insert(Some(folder.to_path_buf()));
                }
                Entry::Occupied(mut entry) if entry.get().as_deref() != Some(folder) => {
                    entry.insert(None);
                }
                Entry::Occupied(_) => {}
            }
        }
    }
}

/// Name a relative path exactly, every byte kept and its parts joined by `/`. Takes the path.
/// Returns the name.
#[cfg(unix)]
pub fn exact_name(path: &Path) -> SurrogateText {
    saw_platform::files::path_text(path)
}

/// Name a relative path exactly, every byte kept and its parts joined by `/`. Takes the path.
/// Returns the name.
#[cfg(not(unix))]
pub fn exact_name(path: &Path) -> SurrogateText {
    let parts: Vec<String> = path.components().map(|part| part.as_os_str().to_string_lossy().into_owned()).collect();
    SurrogateText::Text(parts.join("/"))
}

#[cfg(unix)]
fn path_of_name(name: &SurrogateText) -> Option<PathBuf> {
    saw_platform::files::path_of_text(name)
}

#[cfg(not(unix))]
fn path_of_name(name: &SurrogateText) -> Option<PathBuf> {
    name.as_str().map(PathBuf::from)
}
