//! Names the folders a git command acts on: where its `-C` options lead, and the work tree and
//! repository it names.

use std::path::{Path, PathBuf};

use super::Environment;
use super::runs_directly::{folder_acted_on, read_git_line};
use super::typed_command::read;

const NAMING_VARIABLES: [&str; 3] = ["GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR"];

/// List the folders a git command run here acts on: where its `-C` options lead, then the repository,
/// work tree and common folder its options or environment name, read from there. An unread line names every one.
pub fn folders_a_command_names(here: &Path, args: &[String], environment: &Environment) -> Vec<PathBuf> {
    let line = read_git_line(args);
    let Some(typed) = read(args, environment).ok().filter(|_| line.read) else { return every_folder_it_may_name(here, args, environment) };
    let acted_on = folder_acted_on(here, &line);
    let named = |option: &str, variable: &str| match option.is_empty() {
        false => Some(option.to_string()),
        true => typed.locations.iter().find(|(name, _)| name == variable).map(|(_, value)| value.clone()),
    };
    let given = [named(&typed.git_dir, NAMING_VARIABLES[0]), named(&typed.work_tree, NAMING_VARIABLES[1]), named("", NAMING_VARIABLES[2])];
    let mut folders = vec![acted_on.clone()];
    folders.extend(given.into_iter().flatten().filter(|value| !value.is_empty()).map(|value| acted_on.join(value)));
    folders
}

/// List each folder a line saw cannot read may act on: every `-C` folder, alone and chained, and each
/// value any `--git-dir`, `--work-tree` or naming variable gives, read from each of those.
fn every_folder_it_may_name(here: &Path, args: &[String], environment: &Environment) -> Vec<PathBuf> {
    let (mut starts, mut reached) = (vec![here.to_path_buf()], here.to_path_buf());
    for folder in values_of("-C", args).iter().filter(|folder| !folder.is_empty()) {
        reached = reached.join(folder);
        starts.extend([reached.clone(), here.join(folder)]);
    }
    let variables = environment.iter().filter(|(name, _)| NAMING_VARIABLES.iter().any(|known| name.eq_ignore_ascii_case(known)));
    let options = values_of("--git-dir", args).into_iter().chain(values_of("--work-tree", args));
    let named: Vec<String> = options.chain(variables.map(|(_, value)| value.clone())).filter(|value| !value.is_empty()).collect();
    let mut folders = starts.clone();
    folders.extend(starts.iter().flat_map(|start| named.iter().map(|value| start.join(value))));
    folders
}

/// List every value an option has anywhere on a line, joined by `=` or in the next word.
fn values_of(option: &str, args: &[String]) -> Vec<String> {
    let value = |(at, arg): (usize, &String)| match arg.strip_prefix(option) {
        Some("") => args.get(at + 1).cloned(),
        Some(joined) => joined.strip_prefix('=').map(str::to_string),
        None => None,
    };
    args.iter().enumerate().filter_map(value).collect()
}
