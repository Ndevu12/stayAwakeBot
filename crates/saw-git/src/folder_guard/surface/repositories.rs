//! Finds the repositories one repository reaches: its linked worktrees and its submodules at any
//! depth.

use super::*;
use saw_platform::files::path_of_bytes;

const GIT_DIR_FOUND: [&str; 3] = ["rev-parse", "--path-format=absolute", "--absolute-git-dir"];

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
        if let Some(configured) = last(entries, "core.worktree") {
            return Some(self.resolve(common_dir, &configured));
        }
        if common_dir.file_name().is_some_and(|name| name == ".git") {
            return common_dir.parent().map(Path::to_path_buf);
        }
        let bare = last(entries, "core.bare")?;
        matches!(bare.to_lowercase().as_str(), "true" | "yes" | "on" | "1").then(|| common_dir.to_path_buf())
    }

    /// Find the submodules one view holds: the git directories stored under a `modules/`, and the git
    /// directory git finds in each folder its tree's `.gitmodules` or its index names, recording each tree.
    pub(super) fn submodules_of(&mut self, git_dir: &Path, modules_of: Option<&Path>, tree: &Path) -> Vec<(PathBuf, Option<PathBuf>)> {
        let mut found: Vec<(PathBuf, Option<PathBuf>)> = match modules_of {
            Some(holder) => self.module_git_dirs(holder).into_iter().map(|module| (module, None)).collect(),
            None => Vec::new(),
        };
        if tree == git_dir || !tree.is_dir() {
            return found;
        }
        let mut module_trees = self.submodule_paths(tree);
        match self.gitlinks(git_dir) {
            Some(paths) => module_trees.extend(paths.into_iter().map(|path| tree.join(path))),
            None => self.unexamined.push(format!("{}: git could not list the submodules its index holds", tree.display())),
        }
        for (module_tree, module) in self.git_dirs_found_in(module_trees) {
            self.work_trees.entry(module.clone()).or_insert_with(|| module_tree.clone());
            found.push((module, Some(module_tree)));
        }
        found
    }

    /// Ask git which git directory it finds in each folder holding a `.git`, each folder with its answer.
    fn git_dirs_found_in(&mut self, mut module_trees: Vec<PathBuf>) -> Vec<(PathBuf, PathBuf)> {
        module_trees.retain(|module_tree| paths::lexists(&module_tree.join(".git")));
        module_trees.sort();
        module_trees.dedup();
        let asks: Vec<Call> = module_trees.iter().map(|module_tree| Call::repository(module_tree, &GIT_DIR_FOUND)).collect();
        self.git.run_all(&asks);
        let mut found = Vec::new();
        for (module_tree, ask) in module_trees.into_iter().zip(&asks) {
            let answer = self.git.answer(ask);
            let line = answer.succeeded().and_then(|out| out.split(|byte| *byte == b'\n').next());
            match line.and_then(path_of_bytes).filter(|git_dir| git_dir.is_dir()) {
                Some(git_dir) => found.push((module_tree, git_dir)),
                None => self.unexamined.push(format!("{}: git could not tell which repository it finds there", module_tree.display())),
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

    /// List the folder of each submodule a tree's `.gitmodules` places.
    pub(super) fn submodule_paths(&mut self, tree: &Path) -> Vec<PathBuf> {
        let listed = tree.join(".gitmodules");
        let (pairs, why) = self.list_config_file(&listed);
        if let Some(why) = why {
            self.unexamined.push(format!("{}: {why}", listed.display()));
        }
        pairs
            .into_iter()
            .filter(|(key, _)| key.to_lowercase().starts_with("submodule.") && key.to_lowercase().ends_with(".path"))
            .filter_map(|(_, value)| value.filter(|value| !value.is_empty()))
            .map(|value| self.resolve(tree, &value))
            .collect()
    }

    /// Ask git which paths a git directory's index records as submodules, relative to the top of its
    /// tree, None when git cannot list them.
    pub(super) fn gitlinks(&self, git_dir: &Path) -> Option<Vec<PathBuf>> {
        let listed = self.git.answer(&Call::repository(git_dir, &["ls-files", "--stage", "-z"]));
        let mut found = Vec::new();
        for record in listed.succeeded()?.split(|byte| *byte == 0) {
            let Some(tab) = record.iter().position(|byte| *byte == b'\t') else { continue };
            if record[..tab].starts_with(b"160000 ") {
                found.push(path_of_bytes(&record[tab + 1..])?);
            }
        }
        Some(found)
    }
}

/// Tell whether a repository may reach another one: its git directory stores submodules, its tree
/// holds a `.gitmodules`, or git lists a gitlink in its index or cannot list it.
pub fn reaches_another_repository(git: &Git, git_dir: &Path, tree: &Path, environ: &Environment) -> bool {
    let surface = Surface::new(git, environ);
    paths::lexists(&git_dir.join("modules")) || paths::lexists(&tree.join(".gitmodules"))
        || surface.gitlinks(git_dir).is_none_or(|found| !found.is_empty())
}

impl<'a> Surface<'a> {
    /// Start a reading that has read nothing yet.
    pub(super) fn new(git: &'a Git, environ: &'a Environment) -> Surface<'a> {
        Surface { git, environ, commands: Vec::new(), unexamined: Vec::new(), git_dirs: Vec::new(), work_trees: HashMap::new(),
            views: Vec::new(), files_read: HashMap::new() }
    }

    /// List every repository and view the reading reached past the one it started from, each git
    /// directory with the folder git runs in for it: its working tree, or the git directory without one.
    pub fn reached(&self) -> Vec<(PathBuf, PathBuf)> {
        let Some(first) = self.git_dirs.first() else { return Vec::new() };
        let started = [paths::real_path(first), paths::real_path(&common_dir_of(first, self.environ))];
        let modules = self.git_dirs.iter().filter(|git_dir| !started.contains(&paths::real_path(git_dir))).map(|git_dir| (git_dir, self.work_trees.get(git_dir)));
        let views = self.views.iter().map(|(git_dir, tree)| (git_dir, Some(tree)));
        modules
            .chain(views)
            .map(|(git_dir, tree)| {
                let place = tree.filter(|tree| tree.is_dir() && self.belongs(tree, git_dir)).unwrap_or(git_dir);
                (git_dir.clone(), place.clone())
            })
            .collect()
    }
}
