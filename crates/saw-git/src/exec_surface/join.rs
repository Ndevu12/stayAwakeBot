//! Adds to a reading by parsing what the reading with git found that it lacks.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use super::places::Identity;
use super::reading::Reading;

/// Add to a reading what a reading with git found that it lacks: commands from a setting not yet
/// read, hooks not yet listed or now found to run, includes, a working tree for a git folder none of
/// its commands are graded against, and what could not be read. Takes the reading and the reading
/// with git, and what names the file a path reaches.
pub fn join(surface: &mut Reading, with_git: Reading, identity: &dyn Fn(&Path) -> Identity) {
    let graded_against: Vec<PathBuf> = surface.commands.iter().map(|command| command.git_dir.clone()).collect();
    let mut read: HashSet<(Identity, String, Option<String>)> =
        surface.commands.iter().map(|command| (identity(&command.entry.source), command.entry.key.clone(), command.entry.value.clone())).collect();
    for command in with_git.commands {
        if read.insert((identity(&command.entry.source), command.entry.key.clone(), command.entry.value.clone())) {
            surface.commands.push(command);
        }
    }
    let mut listed: HashMap<Identity, usize> = surface.hooks.iter().enumerate().map(|(at, hook)| (identity(&hook.path), at)).collect();
    for hook in with_git.hooks {
        match listed.get(&identity(&hook.path)) {
            None => {
                listed.insert(identity(&hook.path), surface.hooks.len());
                surface.hooks.push(hook);
            }
            Some(&at) if hook.runs => surface.hooks[at].runs = true,
            Some(_) => {}
        }
    }
    let mut included: HashSet<(Identity, Identity, bool)> =
        surface.includes.iter().map(|include| (identity(&include.source), identity(&include.target), include.conditional)).collect();
    for include in with_git.includes {
        if included.insert((identity(&include.source), identity(&include.target), include.conditional)) {
            surface.includes.push(include);
        }
    }
    for (git_dir, tree) in with_git.work_trees {
        if surface.work_tree_for(&git_dir).is_none() && !graded_against.contains(&git_dir) {
            surface.work_trees.push((git_dir, tree));
        }
    }
    surface.run_from.extend(with_git.run_from);
    let mut kept = HashSet::new();
    let every = std::mem::take(&mut surface.unexamined).into_iter().chain(with_git.unexamined);
    surface.unexamined = every.filter(|line| kept.insert(line.clone())).collect();
}
