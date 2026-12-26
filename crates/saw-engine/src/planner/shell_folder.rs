//! Names a path the way the shell that typed it does, in a folder the shell reached through a link.

use std::path::{Component, Path, PathBuf};

use saw_detect::tool_names::is_a_tool_folder;
use saw_platform::files::{path_of_text, path_text};
use saw_platform::sandbox::paths::real_path;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// Name some paths from the folder the shell is in, given its own name of that folder, where that is a link a tool reads a folder through.
pub fn from_the_shells_folder(paths: Vec<SurrogateText>, folder: Option<PathBuf>) -> Vec<SurrogateText> {
    let Some(folder) = folder.filter(|folder| is_a_tool_folder_behind_a_link(folder)) else { return paths };
    let by_the_link = |path: SurrogateText| path_of_text(&path).filter(|named| stays_below(named)).map_or(path, |named| path_text(&folder.join(named)));
    paths.into_iter().map(by_the_link).collect()
}

/// Tell whether the working folder is reached by this name through a link a tool reads a folder through.
fn is_a_tool_folder_behind_a_link(folder: &Path) -> bool {
    let is_read = folder.file_name().and_then(|name| name.to_str()).is_some_and(is_a_tool_folder);
    is_read && folder.is_absolute() && folder.is_symlink() && real_path(folder) == real_path(Path::new("."))
}

/// Tell whether a path is a relative one that leads up nowhere.
fn stays_below(path: &Path) -> bool {
    path.components().all(|part| matches!(part, Component::Normal(_) | Component::CurDir))
}
