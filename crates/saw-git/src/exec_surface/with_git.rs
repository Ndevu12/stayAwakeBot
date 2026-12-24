//! Reads what git would execute for a working tree with git's own answer, for the repository and
//! every submodule at any depth, each in every view of it.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use super::asking::RepositorySettings;
use super::config::Reader;
use super::layout::{MAX_GIT_DIRS, last, module_git_dirs};
use super::parsing::commands;
use super::places::{Identity, shown};
use super::reading::{ConfigEntry, Reading};
use crate::waiting::is_git_directory;
use saw_platform::sandbox::paths::tidy;

/// What one repository's views have collected: its settings files, and each hooks folder with
/// whether git runs hooks from it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Collected {
    File(Identity),
    Hooks(Identity, bool),
}

/// A submodule's git folder with its working tree when one is known.
type Submodule = (PathBuf, Option<PathBuf>);

/// List each distinct source of a set of entries, in order. Takes the entries. Returns the sources.
fn sources(entries: &[ConfigEntry]) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = Vec::new();
    for entry in entries {
        if !found.contains(&entry.source) {
            found.push(entry.source.clone());
        }
    }
    found
}

impl Reader<'_> {
    /// Collect what git runs for one view of a repository: the commands its settings name and the
    /// hooks it runs. Takes the reading, the view's working tree (its git folder when it has none),
    /// its common folder, the entries read for it, what only git can resolve in them, git's answer
    /// (none when git cannot run in the view) and what this repository has collected. Returns the
    /// hooks folder git runs hooks from, none when it runs none.
    #[allow(clippy::too_many_arguments)]
    fn read_view(
        &mut self,
        surface: &mut Reading,
        tree: &Path,
        common_dir: &Path,
        mut entries: Vec<ConfigEntry>,
        mut unsure: Vec<String>,
        asked: Option<Option<RepositorySettings>>,
        collected: &mut HashSet<Collected>,
    ) -> Option<PathBuf> {
        let mut identity_of: HashMap<PathBuf, Identity> = sources(&entries).into_iter().map(|source| (source.clone(), self.identity(&source))).collect();
        let git_was_asked = asked.is_some();
        let mut answer = asked.flatten();
        let refused = answer.as_ref().is_some_and(|answer| !answer.git_runs_here);
        if refused {
            answer = None;
        }
        if let Some(answer) = &answer {
            let mut known: HashSet<Identity> = identity_of.values().cloned().collect();
            for path in &answer.files {
                if known.contains(&self.identity(path)) {
                    continue;
                }
                let seen: Vec<PathBuf> = sources(&entries).iter().map(|source| self.real_path(source)).collect();
                let added = self.read_config(path, surface, 0, &seen, None, None);
                identity_of.extend(added.iter().map(|entry| (entry.source.clone(), self.identity(&entry.source))));
                entries.extend(added);
                known.insert(self.identity(path));
            }
        }
        let fresh: Vec<ConfigEntry> = entries.iter().filter(|entry| !collected.contains(&Collected::File(identity_of[&entry.source].clone()))).cloned().collect();
        collected.extend(identity_of.values().cloned().map(Collected::File));
        surface.commands.extend(commands(&fresh, common_dir, self.home.as_deref()));
        let effective = match &answer {
            _ if refused => None,
            None => {
                let found = self.hooks_dir(tree, common_dir, &entries, &mut unsure);
                if git_was_asked {
                    surface.unexamined.extend(unsure);
                    surface.unexamined.push(format!("{}: git did not report which settings it reads", shown(tree)));
                }
                Some(found)
            }
            Some(answer) => match answer.hooks_paths.last() {
                None => Some(common_dir.join("hooks")),
                Some(last) if last.as_os_str().is_empty() => None,
                Some(last) => Some(self.resolve(answer.toplevel.as_deref().unwrap_or(tree), last)),
            },
        };
        let run_from = if self.stands_in.is_some() && !refused {
            let given = answer.map(|answer| answer.hooks_paths).unwrap_or_default();
            self.every_hooks_dir(tree, common_dir, &entries, surface, effective.clone(), &given)
        } else {
            effective.iter().cloned().collect()
        };
        surface.run_from.extend(run_from.iter().cloned());
        for (directory, runs) in run_from.into_iter().map(|directory| (directory, true)).chain([(common_dir.join("hooks"), false)]) {
            let same = self.identity(&directory);
            if !collected.contains(&Collected::Hooks(same.clone(), true)) && collected.insert(Collected::Hooks(same, runs)) {
                let found = self.hooks_in(&directory, runs, surface);
                surface.hooks.extend(found);
            }
        }
        effective
    }

    /// Collect what git runs for one repository in every view of it: the view at its git folder, its
    /// main working tree and every linked worktree. Takes the reading, the view's working tree (none
    /// for a submodule whose tree its settings or `.gitmodules` name), its git folder and whether it
    /// is a submodule. Returns the hooks folder of the view at the git folder, and every submodule
    /// its views hold.
    fn read_repository(&mut self, surface: &mut Reading, tree: Option<&Path>, git_dir: &Path, as_a_submodule: bool) -> (Option<PathBuf>, Vec<Submodule>) {
        let common_dir = self.common_dir_of(git_dir);
        let mut collected = HashSet::new();
        let (mut unsure, mut opened) = (Vec::new(), Vec::new());
        let entries = self.repo_config(git_dir, &common_dir, surface, Some(&mut unsure), Some(&mut opened));
        if let Some(configured) = last(&entries, "core.worktree").filter(|_| as_a_submodule) {
            let recorded = self.resolve(git_dir, configured.value.as_deref().unwrap_or_default());
            surface.set_work_tree(git_dir, recorded);
        }
        let recorded = if as_a_submodule { surface.work_tree_for(git_dir).cloned().or(tree.map(PathBuf::from)) } else { tree.map(PathBuf::from) };
        let tree = recorded.unwrap_or_else(|| git_dir.to_path_buf());
        let git_can_run = (tree == git_dir || self.belongs(&tree, git_dir)) && self.on_disk(&tree).is_dir();
        let answer = git_can_run.then(|| self.repository_settings(&tree));
        let hooks_dir = self.read_view(surface, &tree, &common_dir, [entries.clone(), opened].concat(), unsure, answer, &mut collected);
        let main_worktree = self.main_worktree(&common_dir, &entries);
        if main_worktree.is_none() && self.real_path(git_dir) != self.real_path(&common_dir) {
            surface.unexamined.push(format!(
                "{}: git could not tell where this repository's main working tree is, so what git runs there is not known",
                shown(&common_dir)
            ));
        }
        let mut views = vec![(git_dir.to_path_buf(), tree.clone()), (common_dir.clone(), main_worktree.unwrap_or_else(|| common_dir.clone()))];
        views.extend(self.linked_worktrees(&common_dir, surface));
        let views: Vec<(PathBuf, PathBuf)> =
            views.into_iter().map(|(view_git_dir, view_tree)| (view_git_dir.clone(), if self.belongs(&view_tree, &view_git_dir) { view_tree } else { view_git_dir })).collect();
        let mut submodules = self.submodules_of(surface, Some(&common_dir), &tree);
        let mut read_views = HashSet::new();
        for (position, (view_git_dir, view_tree)) in views.into_iter().enumerate() {
            if !read_views.insert(self.identity(&view_git_dir)) || position == 0 {
                continue;
            }
            let (mut unsure, mut opened) = (Vec::new(), Vec::new());
            let entries = self.repo_config(&view_git_dir, &common_dir, surface, Some(&mut unsure), Some(&mut opened));
            let answer = Some(self.repository_settings(&view_tree));
            self.read_view(surface, &view_tree, &common_dir, [entries, opened].concat(), unsure, answer, &mut collected);
            let holds_its_own_modules = self.real_path(&view_git_dir) != self.real_path(&common_dir);
            let found = self.submodules_of(surface, holds_its_own_modules.then_some(view_git_dir.as_path()), &view_tree);
            submodules.extend(found);
        }
        (hooks_dir, submodules)
    }

    /// Find the submodules one view of a repository holds: the git folders under its `modules/` and
    /// those its tree's `.gitmodules` and index place, recording each tree found. Takes the reading,
    /// the view's git folder (none to leave its `modules/` to another view) and its working tree.
    /// Returns each git folder with its tree when known.
    fn submodules_of(&mut self, surface: &mut Reading, git_dir: Option<&Path>, tree: &Path) -> Vec<Submodule> {
        let mut found: Vec<Submodule> = git_dir.map(|git_dir| module_git_dirs(git_dir, surface).into_iter().map(|module| (module, None)).collect()).unwrap_or_default();
        if git_dir == Some(tree) || !self.on_disk(tree).is_dir() {
            return found;
        }
        for (module, module_tree) in self.submodule_pointers(tree, surface) {
            surface.set_default_work_tree(&module, &module_tree);
            found.push((module, Some(module_tree)));
        }
        for path in self.gitlinks(tree).unwrap_or_default() {
            let module_tree = tree.join(tidy(path));
            let Some(module) = self.on_disk(&module_tree).is_dir().then(|| self.git_dir_of(&module_tree)).flatten() else { continue };
            surface.set_default_work_tree(&module, &module_tree);
            found.push((module, Some(module_tree)));
        }
        found
    }

    /// Read what git would execute for a working tree with git's own answer. Takes the tree.
    /// Returns the reading, or none for a folder that is neither a working tree nor a bare repository.
    pub fn read_with_git(&mut self, work_tree: &Path) -> Option<Reading> {
        let git_dir = self.git_dir_of(work_tree).or_else(|| is_git_directory(work_tree).then(|| work_tree.to_path_buf()))?;
        let common_dir = self.common_dir_of(&git_dir);
        let mut surface = Reading::new(work_tree, &git_dir, &common_dir);
        if !git_dir.is_dir() {
            surface.unexamined.push(format!("{}: not a directory", shown(&git_dir)));
            return Some(surface);
        }
        surface.git_dirs = vec![git_dir.clone()];
        if common_dir != git_dir {
            surface.git_dirs.push(common_dir);
        }
        let (_, found) = self.read_repository(&mut surface, Some(work_tree), &git_dir, false);
        let mut pending = VecDeque::from(found);
        while let Some((module, module_tree)) = pending.pop_front() {
            if surface.git_dirs.contains(&module) {
                continue;
            }
            if let Some(module_tree) = &module_tree {
                surface.set_default_work_tree(&module, module_tree);
            }
            if surface.git_dirs.len() >= MAX_GIT_DIRS {
                surface.unexamined.push(format!("{}: more than {MAX_GIT_DIRS} repositories", shown(&module)));
                break;
            }
            surface.git_dirs.push(module.clone());
            let (_, nested) = self.read_repository(&mut surface, module_tree.as_deref(), &module, true);
            pending.extend(nested);
        }
        Some(surface)
    }
}
