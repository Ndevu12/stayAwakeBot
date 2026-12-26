//! Lists a local folder's symlinks as main's symlink matcher meets them.

use std::fs;
use std::path::{Path, PathBuf};

use saw_detect::matchers::symlink::{LinkOnDisk, Links};
use saw_platform::files::{LinkMet, links_on_the_way, path_text, walk_by_path, with_every_folder_there};
use saw_git::exec_paths::{exec_paths, hooks_path_named};
use saw_platform::sandbox::paths::real_path;

use super::LocalTarget;
use crate::policy::FolderReading;
use saw_platform::files::relative_or_whole;
use saw_utils::encodings::surrogate_text::SurrogateText;

const GIT_FOLDER: &str = ".git";

impl LocalTarget<'_> {
    /// List the folder's symlinks without following them, with where the folder resolves to and where its repository executes
    /// from: the named files when the target reads them alone, else every link a walk of the folder meets.
    pub(super) fn links_on_disk(&self) -> Links {
        let root = self.folder.root();
        if root.is_relative() && std::env::current_dir().is_err() {
            return Links::RootUnresolved;
        }
        let runs_from = self.runs_from().iter().map(|path| path_text(path)).collect();
        let met = if self.names_one_file || self.reads_named_files_only { self.named_links() } else { self.walked_links() };
        let links = met.into_iter().map(|link| self.on_disk(link)).chain(self.links_in_git()).collect();
        Links::OnDisk { root: path_text(&self.where_it_leads(root)), runs_from, links }
    }

    /// Name each place git runs hooks or reads settings from. A copy judged like a checkout has the hooks folders its own files name too.
    fn runs_from(&self) -> Vec<PathBuf> {
        let Some(access) = self.git else { return Vec::new() };
        let followed = |path: &Path| self.where_it_leads(path);
        let Some(stands_in) = &self.stands_in else { return exec_paths(access.git, access.pass, self.folder.root(), &followed) };
        let repository = followed(self.git_folder());
        let named = self.what_git_runs().into_iter().flat_map(|surface| &surface.run_from).map(|folder| followed(folder)).filter(|folder| !repository.starts_with(folder));
        let in_the_checkout = stands_in.checkout_of_a_bare_repository().and_then(|checkout| {
            let hooks = followed(&checkout.join(hooks_path_named(access.git, access.pass, self.git_folder())?));
            (!checkout.starts_with(&hooks)).then_some(hooks)
        });
        exec_paths(access.git, access.pass, self.git_folder(), &followed).into_iter().chain(in_the_checkout).chain(named).collect()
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
                names_folder: with_every_folder_there(&path).is_dir(),
                path: relative_or_whole(root, &path),
            })
            .collect()
    }

    /// Describe a link met on disk: the target it names, `?` when that cannot be read, and where it resolves to.
    fn on_disk(&self, link: LinkMet) -> LinkOnDisk {
        let place = self.folder.root().join(&link.path);
        LinkOnDisk {
            path: path_text(&link.path),
            target: self.target_of(&place).map_or_else(|| "?".into(), |raw| path_text(&raw)),
            resolved: path_text(&self.where_it_leads(&place)),
            leads_through: self.links_below_the_root(&link.path),
            names_folder: link.names_folder,
            name_left_out: link.left_out,
        }
    }

    /// Give the target a link names, None when it cannot be read.
    fn target_of(&self, link: &Path) -> Option<PathBuf> {
        self.stands_in.as_ref().map_or_else(|| fs::read_link(link).ok(), |stands_in| stands_in.link_target(link))
    }

    /// Name each link of the folder on the way where a path in it leads, the ones in its git folder left out.
    pub(super) fn links_below_the_root(&self, path: &Path) -> Vec<SurrogateText> {
        let root = real_path(self.folder.root());
        let met = links_on_the_way(&root.join(path), &|link| self.target_of(link));
        met.iter().filter_map(|link| link.strip_prefix(&root).ok()).filter(|link| !link.starts_with(GIT_FOLDER)).map(path_text).collect()
    }

    /// Follow every link of a path. A copy judged like a checkout is followed and named like the repository it stands for.
    pub(super) fn where_it_leads(&self, path: &Path) -> PathBuf {
        self.stands_in.as_ref().map_or_else(|| real_path(path), |stands_in| stands_in.real_path(path))
    }
}
