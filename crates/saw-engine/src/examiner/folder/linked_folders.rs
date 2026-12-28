//! Names the files a tool reads through a link to a folder.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use saw_detect::tool_names::{is_a_tool_folder, is_read_by_a_tool};
use saw_platform::files::with_every_folder_there;
use saw_platform::sandbox::paths::real_path;

/// Lists the files tools read through the links of one root, each folder behind them once.
pub struct FilesThroughLinks {
    root: PathBuf,
    real_root: PathBuf,
    listed: BTreeMap<(PathBuf, String), Vec<OsString>>,
}

impl FilesThroughLinks {
    /// Start with nothing listed.
    pub fn below(root: &Path) -> FilesThroughLinks {
        FilesThroughLinks { root: root.to_path_buf(), real_root: real_path(root), listed: BTreeMap::new() }
    }

    /// List the files a tool reads below a link to a folder of the root, by the name of the link, none for a folder no tool reads by that name.
    pub fn of(&mut self, link: &Path) -> io::Result<Vec<PathBuf>> {
        let Some(tool_folder) = link.file_name().and_then(|name| name.to_str()).filter(|name| is_a_tool_folder(name)) else { return Ok(Vec::new()) };
        let place = self.root.join(link);
        let folder = real_path(&place);
        if !folder.starts_with(&self.real_root) {
            return Ok(Vec::new());
        }
        match fs::metadata(with_every_folder_there(&place)) {
            Ok(found) if found.is_dir() => {}
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return Err(error),
            _ => return Ok(Vec::new()),
        }
        let names = match self.listed.entry((folder, tool_folder.to_string())) {
            Entry::Occupied(listed) => listed.into_mut(),
            Entry::Vacant(place_for) => {
                let names = names_a_tool_reads(place_for.key())?;
                place_for.insert(names)
            }
        };
        Ok(names.iter().map(|name| link.join(name)).collect())
    }
}

/// List the names in a folder that a tool reads there when it reaches the folder by another name.
fn names_a_tool_reads((folder, tool_folder): &(PathBuf, String)) -> io::Result<Vec<OsString>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(folder)? {
        let name = entry?.file_name();
        if name.to_str().is_some_and(|name| is_read_by_a_tool(tool_folder, name)) && !folder.join(&name).is_dir() {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}
