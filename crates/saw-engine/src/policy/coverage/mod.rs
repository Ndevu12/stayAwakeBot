//! What a reading of a folder covers: content git tracks wherever it sits, never untracked output
//! git ignores in a left-out folder, and the folder names alone where git gives no answer.

mod answer;

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use saw_git::tracked_content::TrackedContent;

use super::ScanOptions;
use answer::GitAnswer;

/// Name the reading rule a policy fingerprint holds, a record judged by the folder names alone judged again.
pub const COVERAGE_RULE: &str = "content git tracks is read wherever it sits; untracked output git ignores in a left-out folder is not";

const GIT_FOLDER: &str = ".git";
const INSTALLED_PACKAGES: &str = "node_modules";

/// How a reading treats one folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderReading {
    /// The folder is read.
    Read,
    /// The folder is left out, and nothing the repository holds is lost with it.
    LeftOut,
    /// The folder is left out by the folder names alone, which the result declares.
    LeftOutDeclared,
    /// The folder is left out by the folder names in a repository git gave no answer about.
    LeftOutUnanswered,
}

/// What a reading of a folder covers, decided once for every reader of it.
#[derive(Debug, Clone)]
pub struct Coverage {
    left_out: BTreeSet<String>,
    from_config: bool,
    repository: bool,
    answer: Option<Rc<GitAnswer>>,
    judged_apart: BTreeSet<PathBuf>,
}

impl Coverage {
    /// Decide by the folder names alone, for a folder git gives no answer about.
    pub fn by_name(options: &ScanOptions) -> Coverage {
        Coverage { left_out: options.exclude_dirs.clone(), from_config: options.exclude_dirs_named, repository: false, answer: None, judged_apart: BTreeSet::new() }
    }

    /// Decide by what git says the folder holds, else by the folder names.
    pub fn by_git_answer(options: &ScanOptions, held: Option<TrackedContent>) -> Coverage {
        let by_name = Coverage::by_name(options);
        let answer = held.map(|held| Rc::new(GitAnswer::of(held, &|name| by_name.left_out.contains(name))));
        Coverage { answer, repository: true, ..by_name }
    }

    /// Decide for a folder written out from a commit, each of its files one git tracks.
    pub fn of_a_commit(options: &ScanOptions) -> Coverage {
        Coverage { answer: Some(Rc::new(GitAnswer::all_committed())), repository: true, ..Coverage::by_name(options) }
    }

    /// Leave out the folders, by their paths relative to the root, that are judged as targets of their own.
    pub fn leaving_out(self, judged_apart: BTreeSet<PathBuf>) -> Coverage {
        Coverage { judged_apart, ..self }
    }

    /// Tell how a folder is read, by its path relative to the root and its name.
    pub fn folder(&self, relative: &Path, name: &str) -> FolderReading {
        if self.judged_apart.contains(relative) {
            return FolderReading::LeftOut;
        }
        let Some(listed) = self.first_listed(relative.components()) else { return FolderReading::Read };
        let a_git_folder = name == GIT_FOLDER && self.left_out.contains(GIT_FOLDER);
        let Some(answer) = &self.answer else {
            return match (self.repository, a_git_folder) {
                (true, true) => FolderReading::LeftOut,
                (true, false) => FolderReading::LeftOutUnanswered,
                (false, _) => FolderReading::LeftOutDeclared,
            };
        };
        let holds_tracked = answer.holds_tracked(relative);
        if a_git_folder {
            FolderReading::LeftOut
        } else if self.from_config {
            if holds_tracked { FolderReading::LeftOutDeclared } else { FolderReading::LeftOut }
        } else if holds_tracked {
            FolderReading::Read
        } else if listed == INSTALLED_PACKAGES || answer.is_ignored(relative) {
            FolderReading::LeftOut
        } else {
            FolderReading::Read
        }
    }

    /// Tell whether a file the walk met is read, by its path relative to the root.
    pub fn reads_file(&self, relative: &Path) -> bool {
        let folders = relative.parent().map(Path::components).into_iter().flatten();
        let (Some(listed), Some(answer)) = (self.first_listed(folders), &self.answer) else { return true };
        answer.tracks(relative) || (listed != INSTALLED_PACKAGES && !answer.is_ignored(relative))
    }

    /// List every name git tracks in the folder, none where git gave no answer.
    pub fn tracked_names(&self) -> &[Vec<u8>] {
        self.answer.as_ref().map_or(&[], |answer| &answer.tracked_names)
    }

    /// Tell whether a file git tracks is read, by its path relative to the root: every folder above it is, and the file.
    pub fn reads_tracked(&self, relative: &Path) -> bool {
        self.reads_below(0, relative)
    }

    /// Tell whether a file is read by a walk that starts at a folder named by its own path, `depth` folders below the root.
    pub fn reads_below(&self, depth: usize, relative: &Path) -> bool {
        let read = |folder: &Path| folder.file_name().and_then(|name| name.to_str()).is_none_or(|name| self.folder(folder, name) == FolderReading::Read);
        relative.ancestors().skip(1).take_while(|folder| folder.components().count() > depth).all(read) && self.reads_file(relative)
    }

    /// List the folder names a reader of committed content leaves out: the config's own, else none.
    pub fn committed_left_out(options: &ScanOptions) -> BTreeSet<String> {
        if options.exclude_dirs_named { options.exclude_dirs.clone() } else { BTreeSet::new() }
    }

    /// Give the committed files among some that lie in no folder the config leaves out.
    pub fn committed_and_read(options: &ScanOptions, files: impl IntoIterator<Item = PathBuf>) -> Vec<PathBuf> {
        let left_out = Coverage::committed_left_out(options);
        let is_read = |file: &PathBuf| !file.ancestors().skip(1).filter_map(|above| above.file_name()?.to_str()).any(|above| left_out.contains(above));
        files.into_iter().filter(is_read).collect()
    }

    /// List the folder names the search for installed packages leaves out.
    pub fn installed_left_out(&self) -> BTreeSet<String> {
        self.left_out.clone()
    }

    fn first_listed<'p>(&self, parts: impl IntoIterator<Item = Component<'p>>) -> Option<&str> {
        parts.into_iter().find_map(|part| match part {
            Component::Normal(name) => name.to_str().and_then(|name| self.left_out.get(name)).map(String::as_str),
            _ => None,
        })
    }
}
