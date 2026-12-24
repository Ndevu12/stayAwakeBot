//! Finds a repository's folders: its git folder and common folder, its worktrees, its submodules'
//! git folders and the hooks in a hooks folder.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use saw_utils::characters::lowercase_text;

use super::config::{Reader, list_config_file};
use super::places::{exception_name, parent, read_regular_text, shown};
use super::reading::{ConfigEntry, HookFile, Reading};
use crate::Git;
use crate::contexts::HOOK_NAMES;
use saw_platform::files::path_text;
use saw_platform::system_programs::is_runnable;
use saw_platform::files::presence::{anything_at, is_link};
use saw_platform::sandbox::paths::real_path;

pub const MAX_GIT_DIRS: usize = 256;

/// Find a repository's git folder and the folder it shares with its other worktrees, the repository's own folder for a bare one.
pub fn git_folders(git: &Git, repository: &Path) -> (PathBuf, PathBuf) {
    let reader = Reader::new(git, None);
    let git_dir = reader.git_dir_of(repository).unwrap_or_else(|| repository.to_path_buf());
    let common_dir = reader.common_dir_of(&git_dir);
    (git_dir, common_dir)
}

/// List what stays in a repository's folder with a copy's files checked out there: its git folders, and each linked worktree the copy has nothing in the place of.
pub fn own_places(git: &Git, repository: &Path, copy: &Path) -> Vec<PathBuf> {
    let (git_dir, common_dir) = git_folders(git, repository);
    let folder = real_path(repository);
    let is_apart = |tree: &PathBuf| !real_path(tree).strip_prefix(&folder).is_ok_and(|inside| anything_at(&copy.join(inside)));
    let worktrees = Reader::new(git, None).linked_worktrees(&common_dir, &mut Reading::default()).into_iter().map(|(_, tree)| tree).filter(is_apart);
    [repository.join(".git"), git_dir, common_dir].into_iter().chain(worktrees).collect()
}

/// List a folder's entries sorted by the code points of each name.
fn sorted_entries(folder: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut found = fs::read_dir(folder)?.map(|entry| entry.map(|entry| entry.path())).collect::<std::io::Result<Vec<_>>>()?;
    found.sort_by_cached_key(|path| path_text(path).code_points());
    Ok(found)
}

/// Find the last entry of a key with a value. Takes the entries and the key, lowercase. Returns it.
pub fn last<'e>(entries: &'e [ConfigEntry], key: &str) -> Option<&'e ConfigEntry> {
    entries.iter().rev().find(|entry| lowercase_text(&entry.key) == key && entry.value.as_deref().is_some_and(|v| !v.is_empty()))
}

impl Reader<'_> {
    /// Follow a `gitdir:` pointer file. Takes the file. Returns the folder it names, or none.
    pub fn pointer(&self, dot_git: &Path) -> Option<PathBuf> {
        let text = read_regular_text(&self.on_disk(dot_git))?;
        let target = text.strip_prefix("gitdir:")?.trim_matches(saw_utils::characters::is_space);
        (!target.is_empty()).then(|| self.resolve(&parent(dot_git), target))
    }

    /// Find the git folder of a working tree. Takes the tree. Returns it, or none.
    pub fn git_dir_of(&self, work_tree: &Path) -> Option<PathBuf> {
        let dot_git = work_tree.join(".git");
        let on_disk = self.on_disk(&dot_git);
        if on_disk.is_dir() {
            return Some(dot_git);
        }
        if anything_at(&on_disk) { self.pointer(&dot_git) } else { None }
    }

    /// Tell whether a tree's `.git` is a pointer file naming a git folder that is not there. Takes
    /// the tree. Returns the answer, no for a `.git` folder or link and when it cannot be told.
    pub fn links_to_no_git_directory(&self, work_tree: &Path) -> bool {
        let dot_git = work_tree.join(".git");
        if is_link(&dot_git) || !dot_git.is_file() {
            return false;
        }
        self.pointer(&dot_git).is_some_and(|git_dir| fs::symlink_metadata(git_dir).is_err_and(|error| error.kind() == ErrorKind::NotFound))
    }

    /// Find where a git folder keeps what its worktrees share. Takes the git folder. Returns it.
    pub fn common_dir_of(&self, git_dir: &Path) -> PathBuf {
        let text = read_regular_text(&git_dir.join("commondir")).unwrap_or_default();
        let named = text.trim_matches(saw_utils::characters::is_space);
        if named.is_empty() { git_dir.to_path_buf() } else { self.resolve(git_dir, named) }
    }

    /// Find each submodule's git folder `.gitmodules` places: the one its `.git` file names, or its
    /// own `.git` folder. Takes the working tree and the reading. Returns each git folder with the
    /// working tree it serves.
    pub fn submodule_pointers(&self, work_tree: &Path, surface: &mut Reading) -> Vec<(PathBuf, PathBuf)> {
        let gitmodules = work_tree.join(".gitmodules");
        let pairs = list_config_file(self.git, &self.on_disk(&gitmodules)).unwrap_or_else(|why| {
            surface.unexamined.push(format!("{}: {why}", shown(&gitmodules)));
            Vec::new()
        });
        let mut found = Vec::new();
        for (key, value) in pairs {
            let lowered = lowercase_text(&key);
            let Some(value) = value.filter(|value| !value.is_empty() && lowered.starts_with("submodule.") && lowered.ends_with(".path")) else { continue };
            let dot_git = self.resolve(work_tree, &value).join(".git");
            let on_disk = self.on_disk(&dot_git);
            if on_disk.is_dir() && !is_link(&on_disk) {
                found.push((dot_git.clone(), parent(&dot_git)));
            } else if anything_at(&on_disk) {
                if let Some(target) = self.pointer(&dot_git) {
                    found.push((target, parent(&dot_git)));
                }
            }
        }
        found
    }

    /// Find every linked worktree of a repository. Takes its common folder and the reading. Returns
    /// each worktree's git folder with its working tree, or with the git folder itself when the
    /// working tree is gone.
    pub fn linked_worktrees(&self, common_dir: &Path, surface: &mut Reading) -> Vec<(PathBuf, PathBuf)> {
        let folder = common_dir.join("worktrees");
        let listed = match sorted_entries(&folder) {
            Ok(listed) => listed,
            Err(error) if error.kind() == ErrorKind::NotFound => return Vec::new(),
            Err(error) => {
                surface.unexamined.push(format!("{}: {}", shown(&folder), exception_name(&error)));
                return Vec::new();
            }
        };
        let mut found = Vec::new();
        for git_dir in listed.into_iter().filter(|path| path.is_dir()) {
            let pointer = read_regular_text(&git_dir.join("gitdir")).unwrap_or_default();
            let named = pointer.trim_matches(saw_utils::characters::is_space);
            let tree = (!named.is_empty()).then(|| parent(&self.resolve(&git_dir, named))).filter(|tree| self.on_disk(tree).is_dir());
            found.push((git_dir.clone(), tree.unwrap_or(git_dir)));
        }
        found
    }

    /// Find a repository's main working tree. Takes its common folder and its settings. Returns the
    /// tree, the common folder itself for a bare repository, or none when the repository does not
    /// record where the tree is.
    pub fn main_worktree(&self, common_dir: &Path, entries: &[ConfigEntry]) -> Option<PathBuf> {
        if common_dir.file_name().is_some_and(|name| name == ".git") {
            return Some(parent(common_dir));
        }
        if let Some(configured) = last(entries, "core.worktree") {
            return Some(self.resolve(common_dir, configured.value.as_deref().unwrap_or_default()));
        }
        let bare = last(entries, "core.bare")?.value.as_deref().map(lowercase_text).unwrap_or_default();
        ["true", "yes", "on", "1"].contains(&bare.as_str()).then(|| common_dir.to_path_buf())
    }

    /// Tell whether a working tree is a view of a git folder: its `.git` leads back to it. Takes the
    /// tree and the git folder. Returns the answer.
    pub fn belongs(&self, tree: &Path, git_dir: &Path) -> bool {
        self.git_dir_of(tree).is_some_and(|found| self.identity(&found) == self.identity(git_dir))
    }

    /// List the files in a hooks folder under a hook's name. Takes the folder, whether git runs hooks
    /// from it and the reading. Returns them by name.
    pub fn hooks_in(&self, hooks_dir: &Path, runs: bool, surface: &mut Reading) -> Vec<HookFile> {
        let on_disk = self.on_disk(hooks_dir);
        if !on_disk.is_dir() {
            return Vec::new();
        }
        let children = match sorted_entries(&on_disk) {
            Ok(children) => children,
            Err(error) => {
                surface.unexamined.push(format!("{}: {}", shown(hooks_dir), exception_name(&error)));
                return Vec::new();
            }
        };
        let mut found = Vec::new();
        for child in children {
            let Some(name) = child.file_name().and_then(|name| name.to_str()) else { continue };
            let base = name.strip_suffix(".local").unwrap_or(name);
            if !HOOK_NAMES.contains(&base) {
                continue;
            }
            let path = hooks_dir.join(name);
            let script = self.on_disk(&path);
            let executable = fs::metadata(&script).is_ok_and(|found| found.is_file()) && is_runnable(&script);
            found.push(HookFile { name: name.to_string(), path: path.clone(), runs: runs && executable });
        }
        found
    }
}

/// Walk the git folders of submodules kept under a git folder's `modules/`. Takes the git folder and
/// the reading. Returns them, shallowest first.
pub fn module_git_dirs(git_dir: &Path, surface: &mut Reading) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = std::collections::VecDeque::from([git_dir.join("modules")]);
    while found.len() < MAX_GIT_DIRS {
        let Some(here) = pending.pop_front() else { break };
        if !here.is_dir() {
            continue;
        }
        let children = match sorted_entries(&here) {
            Ok(children) => children,
            Err(error) => {
                surface.unexamined.push(format!("{}: {}", shown(&here), exception_name(&error)));
                continue;
            }
        };
        for child in children.into_iter().filter(|child| child.is_dir() && !is_link(child)) {
            if child.join("HEAD").exists() && child.join("config").exists() {
                pending.push_back(child.join("modules"));
                found.push(child);
            } else {
                pending.push_back(child);
            }
        }
    }
    if !pending.is_empty() {
        surface.unexamined.push(format!("{}: more than {MAX_GIT_DIRS} submodules", shown(&git_dir.join("modules"))));
    }
    found
}
