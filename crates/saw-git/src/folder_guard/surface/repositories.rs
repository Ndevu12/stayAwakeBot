//! Finds the repositories one repository reaches: its linked worktrees and its submodules at any
//! depth.

use super::*;

impl<'a> Surface<'a> {
    /// Find every linked worktree of a repository, each git directory with its working tree, or
    /// with the git directory itself when the tree is gone.
    pub(super) fn linked_worktrees(&mut self, common_dir: &Path) -> Vec<(PathBuf, PathBuf)> {
        let place = common_dir.join("worktrees");
        let listed = match fs::read_dir(&place) {
            Ok(listed) => listed,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
            Err(error) => {
                self.unexamined.push(format!("{}: {}", place.display(), paths::error_name(&error)));
                return Vec::new();
            }
        };
        let mut git_dirs: Vec<PathBuf> = listed.flatten().map(|entry| entry.path()).filter(|path| path.is_dir()).collect();
        git_dirs.sort();
        git_dirs
            .into_iter()
            .map(|git_dir| {
                let pointer = paths::read_regular_text(&git_dir.join("gitdir")).map(|text| text.trim().to_string()).filter(|text| !text.is_empty());
                let tree = pointer.map(|pointer| self.resolve(&git_dir, &pointer)).and_then(|file| file.parent().map(Path::to_path_buf));
                match tree {
                    Some(tree) if tree.is_dir() => (git_dir, tree),
                    _ => (git_dir.clone(), git_dir),
                }
            })
            .collect()
    }

    /// Find a repository's main working tree: the common directory itself for a bare one, or None
    /// when the repository does not record where it is.
    pub(super) fn main_worktree(&self, common_dir: &Path, entries: &[Entry]) -> Option<PathBuf> {
        if common_dir.file_name().is_some_and(|name| name == ".git") {
            return common_dir.parent().map(Path::to_path_buf);
        }
        if let Some(configured) = last(entries, "core.worktree") {
            return Some(self.resolve(common_dir, &configured));
        }
        let bare = last(entries, "core.bare")?;
        matches!(bare.to_lowercase().as_str(), "true" | "yes" | "on" | "1").then(|| common_dir.to_path_buf())
    }

    /// Find the submodules one view holds: the git directories under its `modules/` and those its
    /// tree's `.gitmodules` and index place, recording each tree found.
    pub(super) fn submodules_of(&mut self, git_dir: Option<&Path>, tree: &Path) -> Vec<(PathBuf, Option<PathBuf>)> {
        let mut found: Vec<(PathBuf, Option<PathBuf>)> = match git_dir {
            Some(git_dir) => self.module_git_dirs(git_dir).into_iter().map(|module| (module, None)).collect(),
            None => Vec::new(),
        };
        if Some(tree) != git_dir && tree.is_dir() {
            for (module, module_tree) in self.submodule_pointers(tree) {
                self.work_trees.entry(module.clone()).or_insert_with(|| module_tree.clone());
                found.push((module, Some(module_tree)));
            }
            for path in self.gitlinks(tree) {
                let module_tree = tree.join(path);
                let module = if module_tree.is_dir() { git_dir_of(&module_tree, self.environ) } else { None };
                if let Some(module) = module {
                    self.work_trees.entry(module.clone()).or_insert_with(|| module_tree.clone());
                    found.push((module, Some(module_tree)));
                }
            }
        }
        found
    }

    /// Walk the git directories of submodules stored under a git directory's `modules/`,
    /// shallowest first.
    pub(super) fn module_git_dirs(&mut self, git_dir: &Path) -> Vec<PathBuf> {
        let mut found = Vec::new();
        let mut pending = vec![git_dir.join("modules")];
        while !pending.is_empty() && found.len() < MAX_GIT_DIRS {
            let here = pending.remove(0);
            if !here.is_dir() {
                continue;
            }
            let mut children: Vec<PathBuf> = match fs::read_dir(&here) {
                Ok(listed) => listed.flatten().map(|entry| entry.path()).collect(),
                Err(error) => {
                    self.unexamined.push(format!("{}: {}", here.display(), paths::error_name(&error)));
                    continue;
                }
            };
            children.sort();
            for child in children {
                if !child.is_dir() || paths::is_symlink(&child) {
                    continue;
                }
                if child.join("HEAD").exists() && child.join("config").exists() {
                    pending.push(child.join("modules"));
                    found.push(child);
                } else {
                    pending.push(child);
                }
            }
        }
        if !pending.is_empty() {
            self.unexamined.push(format!("{}: more than {MAX_GIT_DIRS} submodules", git_dir.join("modules").display()));
        }
        found
    }

    /// Find the git directory of each submodule `.gitmodules` places, with the tree it serves.
    pub(super) fn submodule_pointers(&mut self, tree: &Path) -> Vec<(PathBuf, PathBuf)> {
        let listed = tree.join(".gitmodules");
        let (pairs, why) = self.list_config_file(&listed);
        if let Some(why) = why {
            self.unexamined.push(format!("{}: {why}", listed.display()));
        }
        let mut found = Vec::new();
        for (key, value) in pairs {
            let lowered = key.to_lowercase();
            let Some(value) = value.filter(|v| !v.is_empty() && lowered.starts_with("submodule.") && lowered.ends_with(".path")) else { continue };
            let dot_git = self.resolve(tree, &value).join(".git");
            if dot_git.is_dir() && !paths::is_symlink(&dot_git) {
                let parent = dot_git.parent().unwrap_or(tree).to_path_buf();
                found.push((dot_git, parent));
            } else if paths::lexists(&dot_git) {
                if let Some(target) = pointer(&dot_git, self.environ) {
                    found.push((target, dot_git.parent().unwrap_or(tree).to_path_buf()));
                }
            }
        }
        found
    }

    /// Ask git which paths its index records as submodules, relative to the tree.
    pub(super) fn gitlinks(&self, tree: &Path) -> Vec<String> {
        let listed = self.git.answer(&Call::repository(tree, &["ls-files", "--stage", "-z"]));
        let Some(listed) = listed.succeeded() else { return Vec::new() };
        listed
            .split(|byte| *byte == 0)
            .filter_map(|record| {
                let tab = record.iter().position(|byte| *byte == b'\t')?;
                record[..tab].starts_with(b"160000 ").then(|| String::from_utf8_lossy(&record[tab + 1..]).into_owned())
            })
            .collect()
    }
}

/// Tell whether a repository's git directory or working tree reaches a submodule the reading walks,
/// or holds a part the reading cannot examine.
pub fn reaches_another_repository(git: &Git, git_dir: &Path, tree: &Path, environ: &Environment) -> bool {
    let mut surface = Surface::new(git, environ);
    let found = surface.submodules_of(Some(git_dir), tree);
    !found.is_empty() || !surface.unexamined.is_empty()
}

impl<'a> Surface<'a> {
    /// Start a reading that has read nothing yet.
    pub(super) fn new(git: &'a Git, environ: &'a Environment) -> Surface<'a> {
        Surface { git, environ, commands: Vec::new(), unexamined: Vec::new(), git_dirs: Vec::new(), work_trees: HashMap::new(),
            files_read: HashMap::new() }
    }

    /// List every repository the reading reached past the one it started from, each git directory
    /// with the folder git runs in for it: its working tree, or the git directory without one.
    pub fn reached(&self) -> Vec<(PathBuf, PathBuf)> {
        let Some(first) = self.git_dirs.first() else { return Vec::new() };
        let started = [paths::real_path(first), paths::real_path(&common_dir_of(first, self.environ))];
        let mut found = Vec::new();
        for git_dir in self.git_dirs.iter().filter(|git_dir| !started.contains(&paths::real_path(git_dir))) {
            let tree = self.work_trees.get(git_dir).filter(|tree| tree.is_dir() && self.belongs(tree, git_dir));
            found.push((git_dir.clone(), tree.cloned().unwrap_or_else(|| git_dir.clone())));
        }
        found
    }
}
