//! A sandbox whose paths are in the form git for Windows takes.

use std::path::{Path, PathBuf};

use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

/// Write a path in the form git for Windows takes: `C:\x` for `\\?\C:\x`.
pub fn as_git_takes(path: &Path) -> PathBuf {
    path.to_string_lossy().strip_prefix(r"\\?\").map_or_else(|| path.to_path_buf(), PathBuf::from)
}

/// Make a folder in the sandbox and give its path in the form git takes.
pub fn folder_in(isolated: &Isolated, relative: &str) -> PathBuf {
    as_git_takes(&isolated.folder(relative).unwrap())
}

/// Make a git handle whose folders and variables name ordinary paths.
pub fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: folder_in(isolated, "hooks"), neutral: folder_in(isolated, "neutral/dir") };
    let variables = isolated.sandbox().env().os_variables().iter().map(|(name, value)| (name.clone(), as_git_takes(Path::new(value)).into_os_string()));
    Git::new(folders, variables.collect())
}
