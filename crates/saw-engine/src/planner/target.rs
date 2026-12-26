//! A local target the planner names, and the scope that answers about it.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use saw_platform::files::StandsIn;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::policy::JudgedRepository;

const NAMED_FILE_SKIPS: &[&str] = &[
    "what its history still stores",
    "whether an installed package matches what was published",
    "what a previous cleanup left behind",
    "an audit against an external advisory service",
];
const FOLDER_SKIPS: &[&str] = &["what a commit introduced", "what earlier versions still hold"];
const NO_PROJECT_TO_MEASURE_FROM: &str = "Nothing here is under git, so a file's path is measured from the path you named. \
     Checks that key on where a file sits in a project — a workflow under `.github/workflows`, for one — apply only as far \
     as that reaches. Name the folder the project starts at to give them the whole path.";

/// What a target is read as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TargetKind {
    Repository,
    Directory,
    OneFile,
}

impl TargetKind {
    /// Name the kind in main's words. Returns the name.
    pub fn name(self) -> &'static str {
        match self {
            TargetKind::Repository => "repository",
            TargetKind::Directory => "directory",
            TargetKind::OneFile => "file",
        }
    }
}

/// What makes a target the same target as another: its root, the files it is narrowed to and the
/// folder under the root it reads, each path compared as written.
pub type TargetKey = (OsString, Option<Vec<OsString>>, Option<OsString>);

/// One thing to examine, and the scope that answers about it: which matchers may run, what the
/// verdict is about, where a walk over the whole target starts and what went unread. Every path is
/// relative to `root`. `within` names the part of it that is read, `include_only` the files the
/// reading is narrowed to, and `also_read` files a whole reading adds from the folders left out by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedTarget {
    pub root: PathBuf,
    pub include_only: Option<Vec<PathBuf>>,
    pub also_read: Vec<PathBuf>,
    pub kind: TargetKind,
    pub within: Option<PathBuf>,
    pub unread_destination: Option<&'static str>,
    pub rooted_at_a_repository: bool,
    pub cloned_by_saw: Option<String>,
    pub changes_since: Option<ChangesSince>,
    pub stands_for: Option<RepositoryRevision>,
    pub held_apart: Vec<HeldApart>,
    /// The git folder that tracks the files, for a working tree used with one kept apart from it.
    pub git_dir: Option<PathBuf>,
    /// The repositories below the folder that are judged as targets of their own.
    pub repositories_apart: Vec<PathBuf>,
    /// The lockfiles the project holds beside the files under the root, known by name alone.
    pub lockfiles_beside: Vec<PathBuf>,
}

/// A file of a repository that a copy of it cannot hold: its path, mode and object in the repository's git.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldApart {
    pub path: SurrogateText,
    pub mode: String,
    pub object: String,
}

impl HeldApart {
    /// Give the file as one entry of a git listing.
    pub fn entry(&self) -> (SurrogateText, Vec<(String, String)>) {
        (self.path.clone(), vec![(self.mode.clone(), self.object.clone())])
    }
}

/// The repository a copy of its files stands for, the revision the copy holds, and whose git
/// settings and hooks apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryRevision {
    pub repository: PathBuf,
    pub revision: String,
    pub settings_of: SettingsOf,
}

/// Whose git settings and hooks a copy is judged with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsOf {
    /// The repository's own, the ones the operator's checkout runs with.
    TheRepository,
    /// The copy's own, the ones a branch carries to wherever it is pushed.
    TheCopy,
    /// The repository's own as they apply with the copy checked out: a path that leads into the repository leads to the copy's file.
    ACheckout(StandsIn),
    /// The repository's own as its folder holds them: it is bare, and only the links of the copy lead where they do in a checkout.
    ABareRepository(StandsIn),
}

/// The commit a reading of only the later changes starts from, and the merges made after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangesSince {
    pub commit: String,
    pub merges: Vec<String>,
}

impl PlannedTarget {
    /// Plan a whole folder, read from its root. Takes the folder and what it is read as. Returns the
    /// target.
    pub fn whole(root: PathBuf, kind: TargetKind) -> PlannedTarget {
        PlannedTarget { root, include_only: None, also_read: Vec::new(), kind, within: None, unread_destination: None, rooted_at_a_repository: false, cloned_by_saw: None, changes_since: None, stands_for: None, held_apart: Vec::new(), git_dir: None, repositories_apart: Vec::new(), lockfiles_beside: Vec::new() }
    }

    /// Plan a copy of a repository's files as that repository at a revision, its history read from
    /// the repository.
    pub fn fix_copy(copy: PathBuf, repository: PathBuf, revision: String) -> PlannedTarget {
        PlannedTarget::copy_standing_for(copy, RepositoryRevision { repository, revision, settings_of: SettingsOf::TheRepository })
    }

    /// Plan a copy of a repository's files with its history read from the repository at the
    /// revision, and its git settings and hooks from the copy itself.
    pub fn branch_copy(copy: PathBuf, repository: PathBuf, revision: String) -> PlannedTarget {
        PlannedTarget::copy_standing_for(copy, RepositoryRevision { repository, revision, settings_of: SettingsOf::TheCopy })
    }

    fn copy_standing_for(copy: PathBuf, stands_for: RepositoryRevision) -> PlannedTarget {
        PlannedTarget { rooted_at_a_repository: true, stands_for: Some(stands_for), ..PlannedTarget::whole(copy, TargetKind::Repository) }
    }

    /// Plan a copy with the files it cannot hold, read from the repository it stands for.
    pub fn with_files_held_apart(self, held_apart: Vec<HeldApart>) -> PlannedTarget {
        PlannedTarget { held_apart, ..self }
    }

    /// Plan only the files changed and the merges made after a commit of this repository.
    pub fn changes_since(&self, commit: String, files: Vec<PathBuf>, merges: Vec<String>) -> PlannedTarget {
        PlannedTarget { include_only: Some(files), changes_since: Some(ChangesSince { commit, merges }), ..self.clone() }
    }

    /// Plan the same reading with these files added, wherever in the root they sit.
    pub fn also_reading(&self, files: Vec<PathBuf>) -> PlannedTarget {
        PlannedTarget { also_read: files, ..self.clone() }
    }

    /// Plan some of the files a git folder kept apart from its working tree tracks, where that tree holds them.
    pub fn tracked_files(root: PathBuf, git_dir: PathBuf, files: Vec<PathBuf>) -> PlannedTarget {
        PlannedTarget { git_dir: Some(git_dir), ..PlannedTarget::named_files(root, files) }
    }

    /// Plan some of the files in the folder of a repository, each by the name given.
    pub fn named_files(root: PathBuf, files: Vec<PathBuf>) -> PlannedTarget {
        PlannedTarget { include_only: Some(files), rooted_at_a_repository: true, ..PlannedTarget::whole(root, TargetKind::Directory) }
    }

    /// Tell whether the target is some of the files a repository tracks, each named.
    pub fn names_tracked_files(&self) -> bool {
        self.kind == TargetKind::Directory && self.include_only.is_some()
    }

    /// Plan a whole repository saw cloned.
    pub fn cloned_by_saw(root: PathBuf, slug: &str) -> PlannedTarget {
        PlannedTarget { cloned_by_saw: Some(slug.to_string()), ..PlannedTarget::whole(root, TargetKind::Repository) }
    }

    /// Give the folder whose history the examination reads: the repository a copy stands for, else
    /// the root.
    pub fn history_folder(&self) -> &Path {
        self.stands_for.as_ref().map_or(self.root.as_path(), |stands_for| stands_for.repository.as_path())
    }

    /// Tell whether the target is a repository. Returns the answer.
    pub fn is_repo(&self) -> bool {
        self.kind == TargetKind::Repository
    }

    /// Tell whether the target names one file. Returns the answer.
    pub fn names_one_file(&self) -> bool {
        self.kind == TargetKind::OneFile
    }

    /// Name each part of the target the request narrowed the reading to, none for the whole target.
    pub fn narrowed_to(&self) -> Vec<String> {
        if self.changes_since.is_some() {
            return Vec::new();
        }
        let folder = self.within.iter().map(|within| format!("the folder {}", within.display()));
        let files = self.include_only.iter().flatten().map(|name| format!("the file {}", name.display()));
        folder.chain(files).collect()
    }

    /// Tell whether a finding's path here is the one the project around it would use. Returns the
    /// answer.
    pub fn paths_are_project_relative(&self) -> bool {
        self.is_repo() || self.within.is_some() || self.rooted_at_a_repository
    }

    /// Give the folder a walk over the whole target starts at. Returns the folder read under the
    /// root, else the root.
    pub fn scan_root(&self) -> PathBuf {
        match self.read_within() {
            Some(within) => self.root.join(within),
            None => self.root.clone(),
        }
    }

    /// Give the repository judged: the one saw cloned, the one a copy stands for, else the one around the root.
    pub fn repository_judged(&self) -> JudgedRepository<'_> {
        match &self.cloned_by_saw {
            Some(slug) => JudgedRepository::OnGithub(slug),
            None => JudgedRepository::Around(self.stands_for.as_ref().map_or(&self.root, |revision| &revision.repository)),
        }
    }

    /// Name what the verdict is about. Returns the named file for a target naming one, else the
    /// folder a walk over it starts at.
    pub fn label(&self) -> PathBuf {
        match self.include_only.as_deref().and_then(<[PathBuf]>::first) {
            Some(file) if self.names_one_file() => self.root.join(file),
            _ => self.scan_root(),
        }
    }

    /// Give what makes this target the same target as another. Returns the key.
    pub fn key(&self) -> TargetKey {
        let written = |path: &PathBuf| path.as_os_str().to_os_string();
        (written(&self.root), self.include_only.as_ref().map(|files| files.iter().map(written).collect()), self.within.as_ref().map(written))
    }

    /// List what this scope does not look at, in the operator's words. Returns them, none for a
    /// whole repository.
    pub fn skipped(&self) -> &'static [&'static str] {
        if self.names_one_file() {
            NAMED_FILE_SKIPS
        } else if !self.is_repo() {
            FOLDER_SKIPS
        } else {
            &[]
        }
    }

    /// Say what is evaluated only in part for a target with no project to measure paths from.
    /// Returns the note, none for a target whose paths are the project's.
    pub fn where_paths_are_from(&self) -> Option<&'static str> {
        (!self.paths_are_project_relative()).then_some(NO_PROJECT_TO_MEASURE_FROM)
    }

    /// Say what this scope did not look at. Returns the disclosure, none for a scope that looked at
    /// everything.
    pub fn unlooked_at(&self) -> Option<String> {
        let skipped = self.skipped();
        if skipped.is_empty() {
            return None;
        }
        let what = skipped.join("; ");
        Some(if self.names_one_file() {
            format!("Only the file you named was read, so these did not run: {what}. Scan the directory it sits in for those.")
        } else if self.read_within().is_some() {
            format!("Only the directory you named was read, so these did not run: {what}. Scan the repository it sits in for those.")
        } else {
            format!("This target is not a repository, so the checks that read a project's history did not run: {what}.")
        })
    }

    /// Say what lies behind a link that was not read through. Returns the note, none for a target
    /// that is no such link.
    pub fn destination_note(&self) -> Option<String> {
        let into = self.unread_destination?;
        Some(format!("This is a link into {into}, which was not read through. Name that path directly to scan what is behind it."))
    }

    fn read_within(&self) -> Option<&Path> {
        self.within.as_deref().filter(|within| !within.as_os_str().is_empty())
    }
}
