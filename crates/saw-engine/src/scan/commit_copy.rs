//! The files a commit stores, in a folder of saw's, written there by git the way a checkout of the commit writes them.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use saw_git::Git;
use saw_git::history::GitRepo;
use saw_git::history::reads::{GITLINK_MODE, ObjectReads, SYMLINK_MODE};
use saw_git::inside_a_repository::is_bare_repository;
use saw_git::repository_queries::{RepositoryQueries, git_folder_found};
use saw_git::working_tree::checkouts::tracked_files;
use saw_git::working_tree::listed_entries::{Entries, tree_entries};
use saw_git::working_tree::write_files::write_files;
use saw_platform::files::{StandsIn, Way, path_of_text, path_text, same_place, walk_by_path, with_every_folder_there, with_its_folder_there};
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_escape::{decoded, encoded};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::git_paths::composed_path;

use super::copied_links::{lead_links, restore_links};
use crate::examiner::folder::exact_name;
use crate::planner::{HeldApart, PlannedTarget, RepositoryRevision, SettingsOf, TargetKind};

const ATTRIBUTES: &str = ".gitattributes";

/// What a name in a checkout holds: a file's bytes, or the place a link names and the bytes of the file it leads to.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Held {
    File(Vec<u8>),
    Link(SurrogateText, Option<Vec<u8>>),
}

impl Held {
    /// Read what a place holds, None for a folder or a place that cannot be read.
    fn at(place: &Path) -> Option<Held> {
        let kind = fs::symlink_metadata(place).ok()?.file_type();
        if kind.is_symlink() {
            return fs::read_link(place).ok().map(|target| Held::Link(path_text(&target), file_led_to(&with_every_folder_there(place))));
        }
        if kind.is_file() { fs::read(place).ok().map(Held::File) } else { None }
    }
}

/// What a name holds, and whether it opens with only the folders that are there.
pub(super) struct HeldNow {
    pub(super) held: Held,
    pub(super) opens: bool,
}

impl HeldNow {
    /// Read what a place holds with every folder on its way there, None for a folder or a place that cannot be read.
    pub(super) fn at(place: &Path) -> Option<HeldNow> {
        Some(HeldNow { held: Held::at(&with_its_folder_there(place))?, opens: place.metadata().is_ok() })
    }
}

/// Read the file a link leads to, None for a folder or a place that cannot be read.
fn file_led_to(link: &Path) -> Option<Vec<u8>> {
    fs::metadata(link).ok().filter(fs::Metadata::is_file).and_then(|_| fs::read(link).ok())
}

/// What a commit stores: its files and links, and the places of its submodules.
struct Stored {
    files: Entries,
    submodules: Vec<PathBuf>,
}

/// A commit's files in a folder of saw's, and the ones the folder cannot hold under their own names.
pub(super) struct CommitCopy<'a> {
    git: &'a Git,
    repo: PathBuf,
    commit: String,
    folder: PathBuf,
    stands_in: StandsIn,
    held_apart: Vec<HeldApart>,
    versions: BTreeMap<SurrogateText, String>,
}

impl<'a> CommitCopy<'a> {
    /// Write a commit's files into a new folder, None when one could not be read or written.
    pub(super) fn written(git: &'a Git, scratch: &Scratch, repo: &Path, commit: &str) -> Option<CommitCopy<'a>> {
        CommitCopy::holding(git, scratch, repo, commit, &stored_in(git, repo, commit)?)
    }

    /// Write a commit's files, only the ones that differ when the folder of an earlier copy can take them. That folder is gone when it cannot.
    pub(super) fn written_over(earlier: Option<CommitCopy<'a>>, git: &'a Git, scratch: &Scratch, repo: &Path, commit: &str) -> Option<CommitCopy<'a>> {
        let stored = stored_in(git, repo, commit);
        if let Some(earlier) = earlier {
            if let Some(moved) = stored.as_ref().and_then(|stored| earlier.moved_to(scratch, commit, stored)) {
                return Some(moved);
            }
            scratch.release_path(&earlier.folder);
        }
        let stored = stored?;
        CommitCopy::holding(git, scratch, repo, commit, &stored)?.with_links_led(scratch, &stored)
    }

    fn holding(git: &'a Git, scratch: &Scratch, repo: &Path, commit: &str, stored: &Stored) -> Option<CommitCopy<'a>> {
        let tracked = tracked_files(git, repo)?;
        let names: Vec<Vec<u8>> = stored.files.keys().map(encoded).collect::<Option<_>>()?;
        let folder = scratch.new_dir("the files of a commit", None).ok()?;
        if !names.is_empty() && !write_files(git, scratch, repo, &folder, commit, &names) {
            scratch.release_path(&folder);
            return None;
        }
        let is_its_own_git_folder = || git_folder_found(&RepositoryQueries::new(git, None, repo)).is_some_and(|git_folder| same_place(&git_folder, repo));
        let is_bare = is_bare_repository(git, None, repo) == Some(true) && is_its_own_git_folder();
        let stands_in = if is_bare { StandsIn::a_checkout_of(repo, &folder) } else { StandsIn::new(repo, &folder, Arc::new(tracked)) }.with_submodules(stored.submodules.clone());
        let held_apart = held_apart(&folder, &stored.files);
        Some(CommitCopy { git, repo: repo.to_path_buf(), commit: commit.to_string(), folder, stands_in, held_apart, versions: versions(&stored.files) })
    }

    /// Lead each link where it leads in a checkout of the commit, None when one could not be written.
    fn with_links_led(self, scratch: &Scratch, stored: &Stored) -> Option<CommitCopy<'a>> {
        let Ok(stored_links) = lead_links(&self.stands_in, links_among(&stored.files)) else {
            scratch.release_path(&self.folder);
            return None;
        };
        Some(CommitCopy { stands_in: self.stands_in.with_stored_links(stored_links), ..self })
    }

    /// Give the same folder with another commit's files, None when it does not hold each of them under its own name and nothing else.
    fn moved_to(&self, scratch: &Scratch, commit: &str, stored: &Stored) -> Option<CommitCopy<'a>> {
        if !self.held_apart.is_empty() {
            return None;
        }
        let versions = versions(&stored.files);
        let differs = |name: &&SurrogateText| self.versions.get(*name) != versions.get(*name);
        let names: BTreeSet<&SurrogateText> = self.versions.keys().chain(versions.keys()).filter(differs).collect();
        let names: Vec<Vec<u8>> = names.into_iter().map(encoded).collect::<Option<_>>()?;
        restore_links(&self.folder, self.stands_in.stored_links()).ok()?;
        let written = names.is_empty() || write_files(self.git, scratch, &self.repo, &self.folder, commit, &names);
        if !written || !names_in(&self.folder).iter().eq(versions.keys()) {
            return None;
        }
        let folder = self.folder.clone();
        let stands_in = self.stands_in.clone().with_submodules(stored.submodules.clone()).with_stored_links(BTreeMap::new());
        let stored_links = lead_links(&stands_in, links_among(&stored.files)).ok()?;
        Some(CommitCopy { git: self.git, repo: self.repo.clone(), commit: commit.to_string(), folder, stands_in: stands_in.with_stored_links(stored_links), held_apart: Vec::new(), versions })
    }

    /// Give what tells one version of a file from every other: its mode and content, and the attribute files that decide how git writes it.
    /// None for a link, whose file can change while it stays, and for a file the folder cannot hold.
    pub(super) fn version(&self, name: &SurrogateText) -> Option<&str> {
        let version = self.versions.get(name).filter(|version| !version.starts_with(SYMLINK_MODE));
        version.filter(|_| !self.held_apart.iter().any(|file| file.path == *name)).map(String::as_str)
    }

    /// Give what tells the versions of each file of this name in any letter case, empty for none. None when one of them has no version.
    pub(super) fn versions_in_any_case(&self, name: &SurrogateText) -> Option<String> {
        let length = name.as_replaced_str().chars().count();
        let folded = |name: &SurrogateText| composed_path(&name.as_replaced_str(), true);
        let wanted = folded(name);
        let alike = self.versions.keys().filter(|other| other.as_replaced_str().chars().count() == length && folded(other) == wanted);
        alike.map(|other| self.version(other).map(|version| format!(" {version}"))).collect()
    }

    /// Tell whether an attributes file of the commit names a filter, which git runs on a checkout and saw does not.
    pub(super) fn names_a_filter(&self) -> bool {
        let is_filter = |word: &str| word.strip_prefix("filter=").is_some_and(|name| !name.is_empty());
        let names_one = |text: &str| text.lines().filter(|line| !line.trim_start().starts_with('#')).any(|line| line.split_whitespace().skip(1).any(is_filter));
        let files = self.versions.keys().filter(|name| name.as_replaced_str().to_lowercase().ends_with(ATTRIBUTES)).filter_map(path_of_text);
        files.filter_map(|path| fs::read(self.folder.join(path)).ok()).any(|text| names_one(&String::from_utf8_lossy(&text)))
    }

    /// Plan the copy in the place of a target of its repository, judged like a checkout of the commit. None when the commit has nothing where the target is.
    pub(super) fn in_place_of(&self, planned: &PlannedTarget) -> Option<PlannedTarget> {
        let whole = PlannedTarget { root: self.folder.clone(), stands_for: Some(self.as_a_checkout()), held_apart: self.held_apart.clone(), also_read: Vec::new(), ..planned.clone() };
        let one_file = planned.include_only.as_ref().filter(|_| planned.names_one_file()).and_then(|files| files.first());
        let Some(named) = planned.within.as_ref().or(one_file) else { return Some(whole) };
        let place = self.folder.join(named);
        let below = |path: &Path| path.strip_prefix(self.stands_in.copy()).ok().map(Path::to_path_buf);
        let leads_to = self.stands_in.on_disk(&place);
        if let Some(folder) = below(&leads_to).filter(|_| leads_to.is_dir()) {
            return Some(PlannedTarget { within: Some(folder).filter(|folder| !folder.as_os_str().is_empty()), include_only: None, kind: TargetKind::Directory, ..whole });
        }
        let file = below(&self.stands_in.on_disk(place.parent()?).join(place.file_name()?))?;
        let is_there = self.folder.join(&file).symlink_metadata().is_ok() || self.held_apart.iter().any(|apart| apart.path == exact_name(&file));
        is_there.then(|| PlannedTarget { within: None, include_only: Some(vec![file]), kind: TargetKind::OneFile, ..whole })
    }

    fn as_a_checkout(&self) -> RepositoryRevision {
        RepositoryRevision { repository: self.repo.clone(), revision: self.commit.clone(), settings_of: SettingsOf::ACheckout(self.stands_in.clone()) }
    }

    /// Delete the copy's folder.
    pub(super) fn release(self, scratch: &Scratch) {
        scratch.release_path(&self.folder);
    }

    /// Plan some of the copy's files, judged with the repository's own git settings and none of its merges.
    pub(super) fn planned(&self, files: Vec<PathBuf>) -> PlannedTarget {
        PlannedTarget::fix_copy(self.folder.clone(), self.repo.clone(), self.commit.clone()).with_files_held_apart(self.held_apart.clone()).changes_since(self.commit.clone(), files, Vec::new())
    }

    /// Give a place in the copy below the folder its own folder leads to, the place itself when that is not in the copy.
    fn below_its_folder(&self, place: &Path) -> PathBuf {
        let led_to = place.parent().zip(place.file_name()).map(|(folder, name)| self.stands_in.on_disk(folder).join(name));
        led_to.filter(|led_to| led_to.starts_with(self.stands_in.copy())).unwrap_or_else(|| place.to_path_buf())
    }

    /// Read what the commit has under a name, a link with the file it leads to in a checkout. None for nothing or what cannot be read.
    pub(super) fn holds(&self, name: &SurrogateText) -> Option<HeldNow> {
        let Some(apart) = self.held_apart.iter().find(|file| file.path == *name) else {
            let place = self.folder.join(path_of_text(name)?);
            let opens = self.stands_in.followed(&place).1 != Way::OnceAFolderIsThere;
            let held = match Held::at(&self.below_its_folder(&place))? {
                Held::Link(target, _) => Held::Link(target, file_led_to(&self.stands_in.on_disk(&place))),
                file => file,
            };
            return Some(HeldNow { held, opens });
        };
        let bytes = GitRepo::new(&self.repo, self.git, None).read_blobs(std::slice::from_ref(&apart.object), u64::MAX, u64::MAX).remove(&apart.object)?;
        Some(HeldNow { held: if apart.mode.starts_with("100") { Held::File(bytes) } else { Held::Link(decoded(&bytes), None) }, opens: true })
    }
}

/// List what a commit stores, None when git failed.
fn stored_in(git: &Git, repo: &Path, commit: &str) -> Option<Stored> {
    let mut files = tree_entries(git, repo, commit)?;
    let submodules = files.iter().filter(|(_, listed)| !is_a_file(listed)).filter_map(|(name, _)| path_of_text(name)).collect();
    files.retain(|_, listed| is_a_file(listed));
    Some(Stored { files, submodules })
}

/// Tell whether git stores content of a file or link for a name, and no submodule.
fn is_a_file(listed: &[(String, String)]) -> bool {
    listed.iter().all(|(mode, _)| mode != GITLINK_MODE)
}

/// Name the version of each stored file.
fn versions(stored: &Entries) -> BTreeMap<SurrogateText, String> {
    let object = |name: &SurrogateText| stored.get(name).map(|listed| listed.iter().map(|(mode, object)| format!("{mode} {object}")).collect::<Vec<_>>().join(" "));
    let folded = |name: &SurrogateText| name.as_replaced_str().to_lowercase();
    let folder_of = |name: &str| name.strip_suffix(ATTRIBUTES).filter(|folder| folder.is_empty() || folder.ends_with('/')).map(str::to_string);
    let attributes: Vec<(String, String)> = stored.keys().filter_map(|name| Some((folder_of(&folded(name))?, object(name)?))).collect();
    let deciding = |name: &SurrogateText| attributes.iter().filter(|(folder, _)| folded(name).starts_with(folder)).map(|(_, version)| format!(" {version}")).collect::<String>();
    stored.keys().filter_map(|name| Some((name.clone(), object(name)? + &deciding(name)))).collect()
}

/// Name each stored link.
fn links_among(stored: &Entries) -> impl Iterator<Item = &SurrogateText> {
    stored.iter().filter(|(_, listed)| listed.iter().any(|(mode, _)| mode == SYMLINK_MODE)).map(|(name, _)| name)
}

/// Name every file and link in the folder of a copy.
fn names_in(folder: &Path) -> BTreeSet<SurrogateText> {
    let found = walk_by_path(folder, folder, &|path, _| path == Path::new(".git"));
    found.files.iter().chain(found.links.iter().map(|link| &link.path)).map(|path| exact_name(path)).collect()
}

/// List each stored file or link with no place of its own in a folder: another one has it, or shares it, on a disk that takes two names for one.
pub fn held_apart(folder: &Path, stored: &Entries) -> Vec<HeldApart> {
    let there = names_in(folder);
    let folded = |name: &SurrogateText| composed_path(&name.as_replaced_str(), true);
    let files = || stored.iter().filter(|(_, listed)| is_a_file(listed));
    let shared: BTreeSet<String> = files().map(|(name, _)| name).filter(|name| !there.contains(*name)).map(folded).collect();
    if shared.is_empty() {
        return Vec::new();
    }
    let apart = files().filter(|(name, _)| shared.contains(&folded(name)));
    apart.filter_map(|(name, listed)| listed.last().map(|(mode, object)| HeldApart { path: name.clone(), mode: mode.clone(), object: object.clone() })).collect()
}
