//! Turns the paths and globs of a request into the local targets to examine, in order, each once.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::files::glob;
use saw_platform::sandbox::paths::{real_path, tidy};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::PatternError;

use super::LocalPlanner;
use super::discovery::Discovered;
use super::named::{asked_about, sensitive_destination, was_asked_about};
use super::target::{PlannedTarget, TargetKind};
use saw_platform::files::presence::anything_at;

/// The local targets a request names, and the folders a walk could not list that no path of the
/// request names.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LocalPlan {
    pub targets: Vec<PlannedTarget>,
    pub unsearched: Vec<PathBuf>,
}

/// What is at a named path: a link, and what it names when followed.
struct Shape {
    is_link: bool,
    is_dir: bool,
    is_file: bool,
}

impl Shape {
    fn of(path: &Path) -> Shape {
        let followed = fs::metadata(path).ok();
        Shape {
            is_link: fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_symlink()),
            is_dir: followed.as_ref().is_some_and(fs::Metadata::is_dir),
            is_file: followed.as_ref().is_some_and(fs::Metadata::is_file),
        }
    }
}

impl LocalPlanner<'_> {
    /// Turn paths and globs into the local targets to examine. A pattern that finds repositories
    /// gives those. A path that finds none gives the directory or file it names. A named link gives
    /// itself first. A pattern that names nothing gives nothing. Takes the patterns. Returns the
    /// targets in order, each once, with the folders the walk could not list that no pattern names,
    /// or why a search for a sensitive place stopped.
    pub fn resolve_local_targets(&self, patterns: &[SurrogateText]) -> Result<LocalPlan, PatternError> {
        let mut plan = LocalPlan::default();
        let mut seen = HashSet::new();
        for pattern in patterns {
            for target in self.targets_of(pattern, &mut plan.unsearched)? {
                if seen.insert(target.key()) {
                    plan.targets.push(target);
                }
            }
        }
        Ok(plan)
    }

    /// List the targets one pattern names. Takes the pattern and the list of folders no pattern
    /// names that the walk could not list, which it extends. Returns the targets, or why a search
    /// for a sensitive place stopped.
    fn targets_of(&self, pattern: &SurrogateText, unsearched: &mut Vec<PathBuf>) -> Result<Vec<PlannedTarget>, PatternError> {
        let spelled = self.spelled(pattern);
        let named = tidy(spelled.clone());
        if !anything_at(&named) && glob(&named).is_empty() {
            return Ok(Vec::new());
        }
        let shape = Shape::of(&named);
        let mut candidates = Vec::new();
        if shape.is_link {
            let link = self.one_link(&named);
            if let Some(into) = sensitive_destination(&named)? {
                return Ok(vec![PlannedTarget { unread_destination: Some(into), ..link }]);
            }
            candidates.push(link);
        }
        let discovered = if shape.is_file { Discovered::default() } else { self.discover_local_repos(std::slice::from_ref(pattern)) };
        let (asked, here) = (asked_about(spelled), real_path(&named));
        let mut named_is_unreadable = false;
        let only_repositories = self.walk_start(pattern).as_ref() == Some(&named) && !discovered.holds_more && discovered.unreadable.is_empty();
        for unreadable in discovered.unreadable {
            if was_asked_about(&unreadable, &asked) {
                named_is_unreadable = named_is_unreadable || real_path(&unreadable) == here;
                candidates.push(PlannedTarget::whole(unreadable, TargetKind::Directory));
            } else {
                unsearched.push(unreadable);
            }
        }
        if !discovered.repositories.is_empty() {
            if self.judges_what_no_repository_holds && shape.is_dir && !named_is_unreadable && !discovered.repositories.contains(&here) {
                let folder = self.a_directory(&named);
                if !only_repositories || folder.within.is_some() {
                    let repositories_apart = discovered.repositories.iter().filter(|repository| repository.starts_with(&here)).cloned().collect();
                    candidates.push(PlannedTarget { repositories_apart, ..folder });
                }
            }
            candidates.extend(discovered.repositories.into_iter().map(|folder| self.discovered_target(folder)));
        } else if !named_is_unreadable && shape.is_dir {
            candidates.push(self.a_directory(&named));
        } else if !named_is_unreadable && candidates.is_empty() && shape.is_file {
            candidates.push(self.one_file(&named));
        }
        Ok(candidates)
    }

    /// Plan a folder by its path, rooted at that folder whatever repository holds it.
    pub fn folder_itself(&self, folder: &Path) -> PlannedTarget {
        self.discovered_target(real_path(folder))
    }

    /// Plan a folder discovery found. Takes the folder. Returns a repository target, or a directory
    /// target for a folder whose `.git` leads nowhere.
    fn discovered_target(&self, folder: PathBuf) -> PlannedTarget {
        let kind = if self.is_a_repository(&folder) { TargetKind::Repository } else { TargetKind::Directory };
        PlannedTarget::whole(folder, kind)
    }
}
