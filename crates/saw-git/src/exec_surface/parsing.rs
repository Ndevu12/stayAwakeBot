//! Reads what git would execute for a working tree by parsing its repository's settings files, its
//! other worktrees' settings and its submodules' settings.

use std::fs;
use std::path::{Path, PathBuf};

use super::config::{Reader, expanded_by_git};
use super::keys::rule_for;
use super::layout::{MAX_GIT_DIRS, last, module_git_dirs};
use super::places::{normalised, shown};
use super::reading::{Command, ConfigEntry, Reading};
use super::surface::Runs;
use saw_platform::files::presence::anything_at;

/// What git reads in front of a path: that the path need not be there, and the folder git is installed in.
const OPTIONAL: &str = ":(optional)";
const GIT_PREFIX: &str = "%(prefix)/";

/// Make the commands a set of entries names. Takes the entries, the git folder they are graded
/// against and the home folder `~` names. Returns the commands.
pub fn commands(entries: &[ConfigEntry], git_dir: &Path, home: Option<&Path>) -> Vec<Command> {
    entries
        .iter()
        .filter_map(|entry| {
            let rule = rule_for(&entry.key)?;
            let command = rule.command(&entry.key, entry.value.as_deref(), home);
            Some(Command { entry: entry.clone(), rule, command, git_dir: git_dir.to_path_buf() })
        })
        .collect()
}

impl Reader<'_> {
    /// Read one repository's settings in the order git applies them. Takes its git folder, its common
    /// folder, the reading, where to note the includes only git can resolve and where to collect
    /// what is read where the system opens an include. Returns the entries.
    pub fn repo_config(
        &mut self,
        git_dir: &Path,
        common_dir: &Path,
        surface: &mut Reading,
        mut unsure: Option<&mut Vec<String>>,
        mut opened: Option<&mut Vec<ConfigEntry>>,
    ) -> Vec<ConfigEntry> {
        let mut entries = self.read_config(&common_dir.join("config"), surface, 0, &[], unsure.as_deref_mut(), opened.as_deref_mut());
        let mut extras = vec![common_dir.join("config.worktree")];
        if !extras.contains(&git_dir.join("config.worktree")) {
            extras.push(git_dir.join("config.worktree"));
        }
        for extra in extras {
            entries.extend(self.read_config(&extra, surface, 0, &[], unsure.as_deref_mut(), opened.as_deref_mut()));
        }
        entries
    }

    /// Find the hooks folder a repository's parsed settings name. Takes its working tree, its common
    /// folder, its entries and where to note a value only git can resolve. Returns it.
    pub fn hooks_dir(&self, work_tree: &Path, common_dir: &Path, entries: &[ConfigEntry], unsure: &mut Vec<String>) -> PathBuf {
        let configured = entries.iter().rev().find(|entry| {
            rule_for(&entry.key).is_some_and(|rule| rule.runs == Runs::HooksDirectory) && entry.value.as_deref().is_some_and(|v| !v.is_empty())
        });
        let Some(configured) = configured else { return common_dir.join("hooks") };
        let value = configured.value.as_deref().unwrap_or_default();
        if expanded_by_git(value) {
            unsure.push(format!("{}: {} names a path only git can resolve", shown(&configured.source), configured.key));
        }
        self.resolve(work_tree, value)
    }

    /// Find every hooks folder a repository's settings name on any of its branches: git's own on this one, and each one a settings file names.
    /// What git gave stands for a value only it can resolve.
    pub fn every_hooks_dir(&self, work_tree: &Path, common_dir: &Path, entries: &[ConfigEntry], surface: &mut Reading, on_this_branch: Option<PathBuf>, given: &[PathBuf]) -> Vec<PathBuf> {
        let mut always_read = vec![common_dir.join("config")];
        for include in surface.includes.iter().filter(|include| !include.conditional) {
            if always_read.contains(&include.source) {
                always_read.push(include.target.clone());
            }
        }
        let named: Vec<&ConfigEntry> = entries.iter().filter(|entry| rule_for(&entry.key).is_some_and(|rule| rule.runs == Runs::HooksDirectory)).collect();
        let is_always_used = |entry: &&ConfigEntry| always_read.contains(&entry.source) && !entry.value.as_deref().is_some_and(|value| value.starts_with(OPTIONAL));
        let is_always_named = named.iter().any(is_always_used);
        let mut found: Vec<PathBuf> = on_this_branch.into_iter().chain((!is_always_named).then(|| common_dir.join("hooks"))).collect();
        for entry in named {
            let value = entry.value.as_deref().unwrap_or_default();
            let value = value.strip_prefix(OPTIONAL).unwrap_or(value);
            let expanded: Vec<&PathBuf> = value.strip_prefix(GIT_PREFIX).map_or_else(Vec::new, |rest| given.iter().filter(|path| path.ends_with(rest)).collect());
            if !expanded_by_git(value) {
                found.extend((!value.is_empty()).then(|| self.resolve(work_tree, value)));
            } else if expanded.is_empty() {
                surface.unexamined.push(format!("{}: {} names a path only git can resolve", shown(&entry.source), entry.key));
            } else {
                found.extend(expanded.into_iter().map(|path| self.resolve(work_tree, path)));
            }
        }
        found
    }

    /// Read what git would execute for a working tree by parsing its settings. Takes the tree.
    /// Returns the reading, or none for a folder that is no git working tree.
    pub fn read_by_parsing(&mut self, work_tree: &Path) -> Option<Reading> {
        let git_dir = self.git_dir_of(work_tree)?;
        if self.links_to_no_git_directory(work_tree) {
            return None;
        }
        let common_dir = self.common_dir_of(&git_dir);
        let mut surface = Reading::new(work_tree, &git_dir, &common_dir);
        if !git_dir.is_dir() {
            surface.unexamined.push(format!("{}: not a directory", shown(&git_dir)));
            return Some(surface);
        }
        let home = self.home.clone();
        let entries = self.repo_config(&git_dir, &common_dir, &mut surface, None, None);
        surface.git_dirs = vec![git_dir.clone()];
        if common_dir != git_dir {
            surface.git_dirs.push(common_dir.clone());
        }
        surface.commands = commands(&entries, &common_dir, home.as_deref());
        let hooks_dir = self.hooks_dir(work_tree, &common_dir, &entries, &mut Vec::new());
        surface.hooks = self.hooks_in(&hooks_dir, true, &mut surface);
        let default_hooks = common_dir.join("hooks");
        if normalised(&hooks_dir) != normalised(&default_hooks) {
            let more = self.hooks_in(&default_hooks, false, &mut surface);
            surface.hooks.extend(more);
        }
        for config in other_worktree_configs(&common_dir) {
            let read = self.read_config(&config, &mut surface, 0, &[], None, None);
            surface.commands.extend(commands(&read, &common_dir, home.as_deref()));
        }
        let pointed = self.submodule_pointers(work_tree, &mut surface);
        for (module, tree) in &pointed {
            surface.set_default_work_tree(module, tree);
        }
        let mut module_dirs = module_git_dirs(&common_dir, &mut surface);
        module_dirs.extend(pointed.into_iter().map(|(module, _)| module));
        let mut visited: Vec<PathBuf> = Vec::new();
        for module in module_dirs {
            if visited.contains(&module) {
                continue;
            }
            visited.push(module.clone());
            if surface.git_dirs.contains(&module) || surface.git_dirs.len() >= MAX_GIT_DIRS {
                continue;
            }
            surface.git_dirs.push(module.clone());
            let module_entries = self.read_config(&module.join("config"), &mut surface, 0, &[], None, None);
            if let Some(configured) = last(&module_entries, "core.worktree") {
                let tree = self.resolve(&module, configured.value.as_deref().unwrap_or_default());
                surface.set_work_tree(&module, tree);
            }
            surface.commands.extend(commands(&module_entries, &module, home.as_deref()));
            let hooks = self.hooks_in(&module.join("hooks"), true, &mut surface);
            surface.hooks.extend(hooks);
        }
        Some(surface)
    }
}

/// List each linked worktree's own settings file, in the order the folder lists them. Takes the
/// common folder. Returns the files.
fn other_worktree_configs(common_dir: &Path) -> Vec<PathBuf> {
    let Ok(listed) = fs::read_dir(common_dir.join("worktrees")) else { return Vec::new() };
    listed.filter_map(Result::ok).map(|entry| entry.path().join("config.worktree")).filter(|config| anything_at(config)).collect()
}
