//! Plans a file or a directory named by itself, and finds where a named link leads.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use saw_detect::write_sinks::sink_label;
use saw_platform::files::{SpelledOnDisk, answers_in_other_letters, glob};
use saw_git::exec_surface::places::parent;
use saw_platform::sandbox::paths::real_path;
use saw_utils::patterns::PatternError;

use super::LocalPlanner;
use super::repository::holds_git;
use super::target::{PlannedTarget, TargetKind};
use crate::examiner::folder::FilesThroughLinks;

impl LocalPlanner<'_> {
    /// Plan one named file, rooted where a scan of its folder is rooted: at the repository holding
    /// its folder, else at the folder. Takes the path named. Returns the target narrowed to that file.
    pub(super) fn one_file(&self, named: &Path) -> PlannedTarget {
        let here = real_path(&parent(named));
        let enclosing = self.enclosing_repo_root(&here);
        let root = if holds_git(&enclosing) { enclosing } else { here.clone() };
        let file = here.join(named.file_name().unwrap_or_default());
        let relative = file.strip_prefix(&root).map_or_else(|_| file.clone(), |below| as_listed(&root, below));
        let rooted_at_a_repository = holds_git(&root);
        let by_a_link = by_the_link_to_its_folder(named, &root).filter(|name| *name != relative);
        PlannedTarget { include_only: Some(std::iter::once(relative).chain(by_a_link).collect()), rooted_at_a_repository, ..PlannedTarget::whole(root, TargetKind::OneFile) }
    }

    /// Plan one named link with the files a tool reads through it by its name.
    pub(super) fn one_link(&self, named: &Path) -> PlannedTarget {
        let mut link = self.one_file(named);
        if let Some(names) = &mut link.include_only {
            names.extend(names.first().and_then(|name| FilesThroughLinks::below(&link.root).of(name).ok()).unwrap_or_default());
        }
        link
    }

    /// Plan one named directory: a repository, a folder of a repository read from the repository's
    /// root, or a folder by itself. Takes the path named. Returns the target.
    pub(super) fn a_directory(&self, named: &Path) -> PlannedTarget {
        let here = real_path(named);
        if self.is_a_repository(&here) {
            return PlannedTarget::whole(here, TargetKind::Repository);
        }
        let root = self.enclosing_repo_root(&here);
        if !self.is_a_repository(&root) || root == here {
            return PlannedTarget::whole(here, TargetKind::Directory);
        }
        let within = here.strip_prefix(&root).map_or_else(|_| here.clone(), |below| as_listed(&root, below));
        PlannedTarget { within: Some(within), ..PlannedTarget::whole(root, TargetKind::Directory) }
    }
}

/// Name a file by the link its folder is named through, None unless a tool reads it by that name.
fn by_the_link_to_its_folder(named: &Path, root: &Path) -> Option<PathBuf> {
    let folder = parent(named);
    let link = real_path(&parent(&folder)).join(folder.file_name().filter(|_| folder.is_symlink())?);
    let read_there = FilesThroughLinks::below(root).of(link.strip_prefix(root).ok()?).ok()?;
    read_there.into_iter().find(|name| name.file_name() == named.file_name())
}

/// Write a path below a folder in the names the disk lists, on a disk that finds it under others too.
fn as_listed(root: &Path, below: &Path) -> PathBuf {
    if !below.ancestors().any(|part| answers_in_other_letters(&root.join(part))) {
        return below.to_path_buf();
    }
    let spelled = SpelledOnDisk::below(root).spelled(below);
    if spelled.components().count() == below.components().count() { spelled } else { below.to_path_buf() }
}

/// Name the sensitive place a link writes into, by the symlink matcher's own table. Takes the link.
/// Returns the place's label, none for a link that names no such place or cannot be read, or why a
/// search stopped.
pub(super) fn sensitive_destination(link: &Path) -> Result<Option<&'static str>, PatternError> {
    let Ok(target) = fs::read_link(link) else { return Ok(None) };
    sink_label(&written(&target), &written(&real_path(link)))
}

/// Resolve each path a pattern matches, else the path it spells. The pattern has its `~` expanded.
pub(super) fn asked_about(spelled: PathBuf) -> HashSet<PathBuf> {
    let mut matched = glob(&spelled);
    if matched.is_empty() {
        matched.push(spelled);
    }
    matched.iter().map(|path| real_path(path)).collect()
}

/// Tell whether a folder is one of the paths a pattern names. Takes the folder and those paths,
/// resolved. Returns the answer.
pub(super) fn was_asked_about(folder: &Path, asked: &HashSet<PathBuf>) -> bool {
    asked.contains(&real_path(folder))
}

/// Write a path in the form the sensitive-place table is searched in. Takes the path. Returns its
/// text, each byte that is not UTF-8 written U+FFFD.
#[cfg(unix)]
fn written(path: &Path) -> String {
    saw_platform::files::path_text(path).with_surrogates_replaced()
}

/// Write a path in the form the sensitive-place table is searched in. Takes the path. Returns its
/// text.
#[cfg(not(unix))]
fn written(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}
