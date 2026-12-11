//! Names a folder's files for the matchers.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use saw_utils::encodings::surrogate_text::SurrogateText;

/// The names of a folder's files, each with the exact path of the file when its name is not text.
#[derive(Debug, Default)]
pub struct Names {
    pub listed: Vec<String>,
    pub exact: HashMap<String, PathBuf>,
    pub shared: Vec<String>,
    pub unnameable: Vec<String>,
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
        names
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
