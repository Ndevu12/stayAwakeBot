//! Reads one repository and each view of it: the settings each view applies and the hooks folder
//! each runs.

use super::*;
use crate::setting_keys::as_git_reads_it;

impl<'a> Surface<'a> {
    /// Collect what one repository runs in every view of it, giving the git directory of every
    /// submodule its views hold, each with its working tree when one is known.
    pub(super) fn read_repository(&mut self, tree: Option<PathBuf>, git_dir: &Path, as_a_submodule: bool) -> Vec<(PathBuf, Option<PathBuf>)> {
        let common_dir = common_dir_of(git_dir, self.environ);
        let mut collected = Collected::default();
        let (mut unsure, mut opened) = (Vec::new(), Vec::new());
        let entries = self.repo_config(git_dir, &common_dir, &mut unsure, &mut opened);
        if as_a_submodule {
            if let Some(configured) = last(&entries, "core.worktree") {
                let resolved = self.resolve(git_dir, &configured);
                self.work_trees.insert(git_dir.to_path_buf(), resolved);
            }
        }
        let recorded = if as_a_submodule { self.work_trees.get(git_dir).cloned().or(tree) } else { tree };
        let tree = recorded.unwrap_or_else(|| git_dir.to_path_buf());
        let answer = self.asked_where_git_runs(git_dir, &tree);
        let mut all = entries.clone();
        all.extend(opened);
        self.read_view(&tree, &common_dir, all, unsure, answer, &mut collected);
        let main_worktree = self.main_worktree(&common_dir, &entries);
        if main_worktree.is_none() && paths::real_path(git_dir) != paths::real_path(&common_dir) {
            self.unexamined.push(format!("{}: git could not tell where this repository's main working tree is, \
                                          so what git runs there is not known", common_dir.display()));
        }
        let mut views = vec![(git_dir.to_path_buf(), tree.clone()), (common_dir.clone(), main_worktree.unwrap_or_else(|| common_dir.clone()))];
        views.extend(self.linked_worktrees(&common_dir));
        let mut submodules = self.submodules_of(git_dir, Some(&common_dir), &tree);
        let mut read_views: HashSet<Identity> = HashSet::new();
        for (position, (view_git_dir, view_tree)) in views.into_iter().enumerate() {
            if !read_views.insert(file_identity(&view_git_dir)) || position == 0 {
                continue;
            }
            self.views.push((view_git_dir.clone(), view_tree.clone()));
            let (mut unsure, mut opened) = (Vec::new(), Vec::new());
            let mut entries = self.repo_config(&view_git_dir, &common_dir, &mut unsure, &mut opened);
            entries.extend(opened);
            let answer = self.asked_where_git_runs(&view_git_dir, &view_tree);
            self.read_view(&view_tree, &common_dir, entries, unsure, answer, &mut collected);
            let holds_its_own_modules = paths::real_path(&view_git_dir) != paths::real_path(&common_dir);
            submodules.extend(self.submodules_of(&view_git_dir, holds_its_own_modules.then_some(view_git_dir.as_path()), &view_tree));
        }
        submodules
    }

    /// Ask git which settings it reads for one view: in its working tree when that leads back to its
    /// git directory, else in the git directory.
    fn asked_where_git_runs(&self, git_dir: &Path, tree: &Path) -> Option<Option<Reported>> {
        let place = if self.belongs(tree, git_dir) { tree } else { git_dir };
        place.is_dir().then(|| self.repository_settings(place))
    }

    /// Collect the commands the settings of one view of a repository name, from saw's reading joined
    /// with every file git reports it reads, when git can run there.
    pub(super) fn read_view(&mut self, tree: &Path, common_dir: &Path, mut entries: Vec<Entry>, unsure: Vec<String>,
                 ask: Option<Option<Reported>>, collected: &mut Collected) {
        let mut identity_of: HashMap<PathBuf, Identity> = HashMap::new();
        for entry in &entries {
            identity_of.entry(entry.source.clone()).or_insert_with(|| file_identity(&entry.source));
        }
        let asked = ask.is_some();
        let mut answer = ask.flatten();
        let refused = answer.as_ref().is_some_and(|reported| !reported.git_runs_here);
        let git_can_run_here = asked && !refused;
        if refused {
            answer = None;
        }
        if let Some(reported) = &answer {
            let mut known: HashSet<Identity> = identity_of.values().cloned().collect();
            for path in &reported.files {
                if known.contains(&file_identity(path)) {
                    continue;
                }
                let seen: HashSet<PathBuf> = entries.iter().map(|entry| paths::real_path(&entry.source)).collect();
                let added = self.read_config(path, 0, &seen, None, false, None);
                for entry in &added {
                    identity_of.entry(entry.source.clone()).or_insert_with(|| file_identity(&entry.source));
                }
                entries.extend(added);
                known.insert(file_identity(path));
            }
        }
        for entry in &entries {
            if collected.files.contains(&identity_of[&entry.source]) {
                continue;
            }
            if let Some(rule) = rule_for(&entry.key) {
                self.commands.push(Found { rule, key: entry.key.clone() });
            }
        }
        for key in answer.iter().flat_map(|reported| &reported.keys) {
            let already_found = self.commands.iter().any(|found| as_git_reads_it(&found.key) == as_git_reads_it(key));
            if let (Some(rule), false) = (rule_for(key), already_found) {
                self.commands.push(Found { rule, key: key.clone() });
            }
        }
        collected.files.extend(identity_of.values().cloned());
        let mut unsure = unsure;
        let effective: Option<PathBuf> = if refused {
            None
        } else {
            match &answer {
                None => {
                    let effective = self.hooks_dir(tree, common_dir, &entries, &mut unsure);
                    if git_can_run_here {
                        self.unexamined.extend(unsure);
                        self.unexamined.push(format!("{}: git did not report which settings it reads", tree.display()));
                    }
                    Some(effective)
                }
                Some(reported) => match reported.hooks_paths.last() {
                    None => Some(common_dir.join("hooks")),
                    Some(last) if last.is_empty() => None,
                    Some(last) => Some(self.resolve(reported.toplevel.as_deref().unwrap_or(tree), last)),
                },
            }
        };
        for (directory, runs) in [(effective, true), (Some(common_dir.join("hooks")), false)] {
            let Some(directory) = directory else { continue };
            let same = file_identity(&directory);
            if collected.hook_dirs.contains(&(same.clone(), true)) || collected.hook_dirs.contains(&(same.clone(), runs)) {
                continue;
            }
            collected.hook_dirs.insert((same, runs));
            if directory.is_dir() {
                if let Err(error) = fs::read_dir(&directory) {
                    self.unexamined.push(format!("{}: {}", directory.display(), paths::error_name(&error)));
                }
            }
        }
    }

    /// Find the hooks directory a repository's parsed settings name.
    pub(super) fn hooks_dir(&self, tree: &Path, common_dir: &Path, entries: &[Entry], unsure: &mut Vec<String>) -> PathBuf {
        let configured = entries.iter().rev().find(|entry| {
            rule_for(&entry.key).is_some_and(|rule| rule.runs == Runs::HooksDirectory) && entry.value.as_deref().is_some_and(|v| !v.is_empty())
        });
        let Some((entry, value)) = configured.and_then(|entry| entry.value.as_deref().map(|value| (entry, value))) else {
            return common_dir.join("hooks");
        };
        if expanded_by_git(value) {
            unsure.push(format!("{}: {} names a path only git can resolve", entry.source.display(), entry.key));
        }
        self.resolve(tree, value)
    }

    /// Tell whether a working tree is a view of a git directory: its `.git` leads back to it.
    pub(super) fn belongs(&self, tree: &Path, git_dir: &Path) -> bool {
        git_dir_of(tree).is_some_and(|found| file_identity(&found) == file_identity(git_dir))
    }
}
