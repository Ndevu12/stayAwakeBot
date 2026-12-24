//! Lists a local folder's symlinks as main's symlink matcher meets them.

use std::fs;
use std::path::Path;

use saw_detect::matchers::symlink::{LinkOnDisk, Links};
use saw_platform::files::{LinkMet, path_text, walk_by_path};
use saw_git::exec_paths::exec_paths;
use saw_platform::sandbox::paths::real_path;

use super::LocalTarget;
use crate::policy::FolderReading;
use saw_platform::files::relative_or_whole;

impl LocalTarget<'_> {
    /// List the folder's symlinks without following them, with where the folder resolves to and where its repository executes
    /// from: the named files when the target reads them alone, else every link a walk of the folder meets.
    pub(super) fn links_on_disk(&self) -> Links {
        let root = self.folder.root();
        if root.is_relative() && std::env::current_dir().is_err() {
            return Links::RootUnresolved;
        }
        let runs_from = match self.git {
            Some(access) => exec_paths(access.git, access.pass, root).iter().map(|path| path_text(path)).collect(),
            None => Vec::new(),
        };
        let met = if self.names_one_file || self.reads_named_files_only { self.named_links() } else { self.walked_links() };
        let links = met.into_iter().map(|link| on_disk(root, link)).chain(self.links_in_git()).collect();
        Links::OnDisk { root: path_text(&real_path(root)), runs_from, links }
    }

    fn walked_links(&self) -> Vec<LinkMet> {
        let coverage = self.folder.coverage();
        walk_by_path(self.folder.root(), &self.folder.scan_root(), &|relative, name| coverage.folder(relative, name) != FolderReading::Read).links
    }

    fn named_links(&self) -> Vec<LinkMet> {
        let root = self.folder.root();
        let named = self.folder.files().into_iter().filter_map(|name| self.folder.path_of(&name));
        named
            .filter(|path| fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()))
            .map(|path| LinkMet {
                left_out: path.file_name().and_then(|name| name.to_str()).is_some_and(|name| self.folder.coverage().folder(&relative_or_whole(root, &path), name) != FolderReading::Read),
                names_folder: fs::metadata(&path).is_ok_and(|meta| meta.is_dir()),
                path: relative_or_whole(root, &path),
            })
            .collect()
    }
}

/// Describe a link met on disk: the target it names, `?` when that cannot be read, and where it resolves to.
fn on_disk(root: &Path, link: LinkMet) -> LinkOnDisk {
    let path = root.join(&link.path);
    LinkOnDisk {
        target: fs::read_link(&path).map_or_else(|_| "?".into(), |raw| path_text(&raw)),
        resolved: path_text(&real_path(&path)),
        path: path_text(&link.path),
        names_folder: link.names_folder,
        name_left_out: link.left_out,
    }
}
