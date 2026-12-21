//! Plans a file or a directory named by itself, and finds where a named link leads.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use saw_detect::write_sinks::sink_label;
use saw_platform::files::glob;
use saw_git::exec_surface::places::parent;
use saw_platform::sandbox::paths::{expand_user, real_path};
use saw_utils::patterns::PatternError;

use super::LocalPlanner;
use super::repository::holds_git;
use super::target::{PlannedTarget, TargetKind};

impl LocalPlanner<'_> {
    /// Plan one named file, rooted where a scan of its folder is rooted: at the repository holding
    /// its folder, else at the folder. Takes the path named. Returns the target narrowed to that file.
    pub(super) fn one_file(&self, named: &Path) -> PlannedTarget {
        let here = real_path(&parent(named));
        let enclosing = self.enclosing_repo_root(&here);
        let root = if holds_git(&enclosing) { enclosing } else { here.clone() };
        let file = here.join(named.file_name().unwrap_or_default());
        let relative = file.strip_prefix(&root).map_or_else(|_| file.clone(), Path::to_path_buf);
        let rooted_at_a_repository = holds_git(&root);
        PlannedTarget { root, include_only: Some(vec![relative]), kind: TargetKind::OneFile, within: None, unread_destination: None, rooted_at_a_repository, cloned_by_saw: false, changes_since: None, stands_for: None }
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
        let within = here.strip_prefix(&root).map_or_else(|_| here.clone(), Path::to_path_buf);
        PlannedTarget { within: Some(within), ..PlannedTarget::whole(root, TargetKind::Directory) }
    }
}

/// Name the sensitive place a link writes into, by the symlink matcher's own table. Takes the link.
/// Returns the place's label, none for a link that names no such place or cannot be read, or why a
/// search stopped.
pub(super) fn sensitive_destination(link: &Path) -> Result<Option<&'static str>, PatternError> {
    let Ok(target) = fs::read_link(link) else { return Ok(None) };
    sink_label(&written(&target), &written(&real_path(link)))
}

/// Resolve the paths a pattern names. Takes the pattern and the home folder `~` names. Returns
/// each path the pattern matches, else the path the pattern spells, resolved.
pub(super) fn asked_about(pattern: &str, home: &Path) -> HashSet<PathBuf> {
    let spelled = expand_user(pattern, home);
    let mut matched = glob(&spelled.to_string_lossy());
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
