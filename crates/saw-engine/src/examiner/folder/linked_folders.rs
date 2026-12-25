//! Names the files a tool reads through a link to a folder.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use saw_detect::tool_names::{is_a_tool_folder, is_read_by_a_tool};
use saw_platform::sandbox::paths::real_path;

/// List the files a tool reads below a link to a folder of the root, by the name of the link, none for a folder no tool reads by that name.
pub fn files_a_tool_reads(root: &Path, link: &Path) -> io::Result<Vec<PathBuf>> {
    let place = root.join(link);
    let Some(folder) = link.file_name().and_then(|name| name.to_str()).filter(|name| is_a_tool_folder(name)) else { return Ok(Vec::new()) };
    if !real_path(&place).starts_with(real_path(root)) {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(&place)? {
        let name = entry?.file_name();
        if name.to_str().is_some_and(|name| is_read_by_a_tool(folder, name)) && !place.join(&name).is_dir() {
            files.push(link.join(name));
        }
    }
    files.sort();
    Ok(files)
}
