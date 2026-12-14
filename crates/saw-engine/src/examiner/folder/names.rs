//! Names a folder's files for the matchers, every byte of each name kept, as main names them.

use std::path::{Path, PathBuf};

use saw_detect::matchers::FilePath;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// The names of a folder's files, and each name given that no file can have.
#[derive(Debug, Default)]
pub struct Names {
    pub listed: Vec<FilePath>,
    pub unnameable: Vec<FilePath>,
}

impl Names {
    /// List the files a walk found. Takes their paths relative to the root, in walk order. Returns
    /// their names.
    pub fn of(paths: Vec<PathBuf>) -> Names {
        Names { listed: paths.iter().map(|path| FilePath::new(exact_name(path))).collect(), unnameable: Vec::new() }
    }

    /// List the files a reading is narrowed to. Takes their exact names, relative to the root.
    /// Returns their names as given, and each name no file can have.
    pub fn given(names: Vec<SurrogateText>) -> Names {
        let listed: Vec<FilePath> = names.into_iter().map(FilePath::new).collect();
        let unnameable = listed.iter().filter(|name| path_of_name(name.exact()).is_none()).cloned().collect();
        Names { listed, unnameable }
    }
}

/// Name a relative path exactly, every byte kept and its parts joined by `/`. Takes the path.
/// Returns the name.
#[cfg(unix)]
pub fn exact_name(path: &Path) -> SurrogateText {
    saw_platform::files::path_text(path)
}

/// Name a relative path exactly, every unpaired surrogate kept and its parts joined by `/`. Takes
/// the path. Returns the name.
#[cfg(windows)]
pub fn exact_name(path: &Path) -> SurrogateText {
    let parts: Vec<SurrogateText> = path.components().map(|part| saw_platform::files::path_text(Path::new(part.as_os_str()))).collect();
    saw_utils::encodings::surrogate_text::joined(parts.iter().map(SurrogateText::view), "/")
}

/// Name a relative path exactly, its parts joined by `/`. Takes the path. Returns the name.
#[cfg(not(any(unix, windows)))]
pub fn exact_name(path: &Path) -> SurrogateText {
    let parts: Vec<String> = path.components().map(|part| part.as_os_str().to_string_lossy().into_owned()).collect();
    SurrogateText::Text(parts.join("/"))
}

/// Write a name back into the path of its file, relative to the root. Takes the name. Returns the
/// path, or None for a name no file can have.
#[cfg(any(unix, windows))]
pub fn path_of_name(name: &SurrogateText) -> Option<PathBuf> {
    saw_platform::files::path_of_text(name)
}

/// Write a name back into the path of its file, relative to the root. Takes the name. Returns the
/// path, or None for a name no file can have.
#[cfg(not(any(unix, windows)))]
pub fn path_of_name(name: &SurrogateText) -> Option<PathBuf> {
    name.as_str().map(PathBuf::from)
}
