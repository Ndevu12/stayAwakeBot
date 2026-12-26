//! A git command the way the operator typed it, read the way saw's `typed_command` reads it: the
//! settings its command line and environment give and what names its repository.

use super::command_line::command_of_an_option;
use super::Environment;

pub const LOCATION_VARIABLES: [&str; 9] = ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR", "GIT_NAMESPACE", "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM"];
const UNREAD_VARIABLES: [&str; 2] = ["GIT_ATTR_SOURCE", "GIT_SHALLOW_FILE"];
const OPTIONS_WITH_A_VALUE: [&str; 10] = ["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env",
    "--super-prefix", "--attr-source", "--shallow-file", "--exec-path"];
const OPTIONS_WITH_A_SEPARATE_VALUE: [&str; 5] = ["-C", "-c", "--git-dir", "--work-tree", "--namespace"];
const OPTIONS_NOT_READ: [&str; 6] = ["--super-prefix", "--attr-source", "--shallow-file", "--config-env", "--exec-path", "--list-cmds"];
const KEPT_FLAGS: [&str; 9] = ["--no-replace-objects", "--no-lazy-fetch", "--no-optional-locks", "--no-advice",
    "--literal-pathspecs", "--no-literal-pathspecs", "--glob-pathspecs", "--noglob-pathspecs", "--icase-pathspecs"];
const PAGER_FLAGS: [&str; 2] = ["-p", "--paginate"];
const NO_PAGER_FLAGS: [&str; 2] = ["-P", "--no-pager"];
const PRINTS_AND_STOPS: [&str; 4] = ["--exec-path", "--html-path", "--man-path", "--info-path"];
const LISTS_COMMANDS: &str = "--list-cmds=";
const BUILD_OPTIONS: &str = "--build-options";
pub const NOT_READ: &str = "how git would run this command cannot be checked";

/// A git command read through git's own options.
#[derive(Debug, Default, Clone)]
pub struct TypedCommand {
    /// What `--git-dir` names, unchanged.
    pub git_dir: String,
    /// What `--work-tree` names, unchanged.
    pub work_tree: String,
    /// Whether `--bare` was given.
    pub bare: bool,
    /// The settings the environment and `-c` give, in git's order. None stands for a key given
    /// without `=`.
    pub settings: Vec<(String, Option<String>)>,
    /// The variables that name the repository, with their values.
    pub locations: Vec<(String, String)>,
    /// Whether the last of git's own pager options asks for one.
    pub asks_for_a_pager: bool,
    /// The subcommand, empty when the line names none.
    pub sub: String,
    /// The arguments after the subcommand.
    pub rest: Vec<String>,
    /// Git's own options a replay keeps, the pathspec variables written as options first.
    pub flags: Vec<String>,
    /// What `--namespace` or `GIT_NAMESPACE` names, empty when none.
    pub namespace: String,
    /// The folder `GIT_TEMPLATE_DIR` names, empty when none.
    pub template: String,
    /// The configuration files the environment names.
    pub setting_files: Vec<String>,
    /// The author and committer variables the environment gives, with their values.
    pub identity: Vec<(String, String)>,
}

impl TypedCommand {
    /// Tell whether the command names its repository, index or objects itself.
    pub fn names_its_repository(&self) -> bool {
        let named = self.locations.iter().any(|(name, _)| {
            !matches!(name.as_str(), "GIT_NAMESPACE" | "GIT_CEILING_DIRECTORIES" | "GIT_DISCOVERY_ACROSS_FILESYSTEM")
        });
        !self.git_dir.is_empty() || !self.work_tree.is_empty() || self.bare || named
    }

    /// List the options that name the command's repository, in git's own spelling.
    pub fn location_options(&self) -> Vec<String> {
        let mut options = Vec::new();
        if !self.git_dir.is_empty() {
            options.push(format!("--git-dir={}", self.git_dir));
        }
        if !self.work_tree.is_empty() {
            options.push(format!("--work-tree={}", self.work_tree));
        }
        if self.bare {
            options.push("--bare".to_string());
        }
        options
    }
}

/// Read a git command line through git's own options and its environment, or give `NOT_READ` when
/// an option or the settings cannot be read.
pub fn read(args: &[String], environment: &Environment) -> Result<TypedCommand, &'static str> {
    let mut settings = environment_settings(environment).ok_or(NOT_READ)?;
    if UNREAD_VARIABLES.iter().any(|name| environment.get(*name).is_some_and(|value| !value.is_empty())) {
        return Err(NOT_READ);
    }
    let mut command = read_line(args)?;
    settings.append(&mut command.settings);
    command.settings = settings;
    command.flags = pathspec_flags(environment).into_iter().chain(command.flags).collect();
    command.locations = LOCATION_VARIABLES
        .iter()
        .filter_map(|name| environment.get(*name).filter(|value| !value.is_empty()).map(|value| (name.to_string(), value.clone())))
        .collect();
    if command.namespace.is_empty() {
        command.namespace = environment.get("GIT_NAMESPACE").cloned().unwrap_or_default();
    }
    command.template = environment.get(TEMPLATE_VARIABLE).cloned().unwrap_or_default();
    command.setting_files = SETTING_FILE_VARIABLES.iter().filter_map(|name| environment.get(*name).filter(|value| !value.is_empty()).cloned()).collect();
    command.identity = IDENTITY_VARIABLES.iter().filter_map(|name| environment.get(*name).map(|value| (name.to_string(), value.clone()))).collect();
    Ok(command)
}

/// Tell whether git answers a command line without opening a repository or starting a program: with its version, one of
/// its own folders, its commands or how to use it.
pub fn needs_no_repository(args: &[String]) -> bool {
    read_line(args).is_ok_and(|command| match command.sub.as_str() {
        _ if command.asks_for_a_pager => false,
        "" => command.rest.is_empty() && args.last().is_none_or(|last| !last.is_empty()),
        "version" => command.rest.iter().all(|arg| arg == BUILD_OPTIONS || !arg.starts_with('-')),
        _ => false,
    })
}

/// Read what a git command line gives by itself.
fn read_line(args: &[String]) -> Result<TypedCommand, &'static str> {
    let mut command = TypedCommand::default();
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        if let Some(sub) = if arg.starts_with('-') { command_of_an_option(arg) } else { Some(arg) } {
            command.sub = sub.to_string();
            command.rest = args[index + 1..].to_vec();
            return Ok(command);
        }
        if PRINTS_AND_STOPS.contains(&arg) || arg.starts_with(LISTS_COMMANDS) {
            command.asks_for_a_pager = false;
            return Ok(command);
        }
        let (name, value) = match arg.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (arg, None),
        };
        if OPTIONS_NOT_READ.contains(&name) {
            return Err(NOT_READ);
        }
        if KEPT_FLAGS.contains(&arg) {
            command.flags.push(arg.to_string());
            index += 1;
            continue;
        }
        if PAGER_FLAGS.contains(&arg) || NO_PAGER_FLAGS.contains(&arg) {
            command.asks_for_a_pager = PAGER_FLAGS.contains(&arg);
            index += 1;
            continue;
        }
        if arg == "--bare" {
            command.bare = true;
            index += 1;
            continue;
        }
        if !OPTIONS_WITH_A_VALUE.contains(&name) {
            return Err(NOT_READ);
        }
        let value = match value {
            Some(joined) => {
                index += 1;
                joined.to_string()
            }
            None => {
                if index + 1 >= args.len() || !OPTIONS_WITH_A_SEPARATE_VALUE.contains(&name) {
                    return Err(NOT_READ);
                }
                index += 2;
                args[index - 1].clone()
            }
        };
        match name {
            "-c" => {
                let (key, setting) = match value.split_once('=') {
                    Some((key, setting)) => (key.to_string(), Some(setting.to_string())),
                    None => (value.clone(), None),
                };
                if key.is_empty() {
                    return Err(NOT_READ);
                }
                command.settings.push((key, setting));
            }
            "--git-dir" => command.git_dir = value,
            "--work-tree" => command.work_tree = value,
            "--namespace" => command.namespace = value,
            _ => {}
        }
    }
    Ok(command)
}

/// Read the settings a command's environment gives git, in the order git reads them. None when one
/// cannot be read.
fn environment_settings(environment: &Environment) -> Option<Vec<(String, Option<String>)>> {
    let mut settings = Vec::new();
    if let Some(parameters) = environment.get("GIT_CONFIG_PARAMETERS").filter(|value| !value.is_empty()) {
        settings.extend(quoted_settings(parameters)?);
    }
    if let Some(count) = environment.get("GIT_CONFIG_COUNT").filter(|value| !value.is_empty()) {
        if !count.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        for number in 0..count.parse::<usize>().ok()? {
            let key = environment.get(&format!("GIT_CONFIG_KEY_{number}")).filter(|key| !key.is_empty())?;
            let value = environment.get(&format!("GIT_CONFIG_VALUE_{number}"))?;
            settings.push((key.clone(), Some(value.clone())));
        }
    }
    Some(settings)
}

/// Read the quoted `'key'='value'` or `'key=value'` items of `GIT_CONFIG_PARAMETERS`. None for a
/// value git did not write.
fn quoted_settings(text: &str) -> Option<Vec<(String, Option<String>)>> {
    let mut settings = Vec::new();
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b' ' {
            index += 1;
            continue;
        }
        let (first, next) = quoted(text, index)?;
        index = next;
        if bytes.get(index) == Some(&b'=') {
            let (second, next) = quoted(text, index + 1)?;
            index = next;
            settings.push((first, Some(second)));
        } else {
            match first.split_once('=') {
                Some((key, value)) => settings.push((key.to_string(), Some(value.to_string()))),
                None => settings.push((first, None)),
            }
        }
    }
    Some(settings)
}

/// Read one word quoted the way git quotes it, from `index`, with where it ends. None for a word
/// quoted another way.
fn quoted(text: &str, mut index: usize) -> Option<(String, usize)> {
    let mut word = String::new();
    while text[index..].starts_with('\'') {
        let end = index + 1 + text[index + 1..].find('\'')?;
        word.push_str(&text[index + 1..end]);
        index = end + 1;
        if text[index..].starts_with("\\'") || text[index..].starts_with("\\!") {
            word.push_str(&text[index + 1..index + 2]);
            index += 2;
            continue;
        }
        return Some((word, index));
    }
    None
}

/// Write the pathspec variables of a command's environment in the form of git's own options.
fn pathspec_flags(environment: &Environment) -> Vec<String> {
    let mut flags = Vec::new();
    for (name, kind) in PATHSPEC_VARIABLES.iter().zip(PATHSPEC_KINDS) {
        let Some(value) = environment.get(*name) else { continue };
        let on = !matches!(value.trim().to_lowercase().as_str(), "" | "0" | "false" | "no" | "off");
        if on || kind == "literal" {
            flags.push(if on { format!("--{kind}-pathspecs") } else { "--no-literal-pathspecs".to_string() });
        }
    }
    flags
}

const PATHSPEC_KINDS: [&str; 4] = ["literal", "glob", "noglob", "icase"];
const SETTING_FILE_VARIABLES: [&str; 3] = ["GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG"];
const SETTINGS_VARIABLES: [&str; 2] = ["GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT"];
const NUMBERED_SETTINGS: [&str; 2] = ["GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"];
const TEMPLATE_VARIABLE: &str = "GIT_TEMPLATE_DIR";
const PATHSPEC_VARIABLES: [&str; 4] = ["GIT_LITERAL_PATHSPECS", "GIT_GLOB_PATHSPECS", "GIT_NOGLOB_PATHSPECS", "GIT_ICASE_PATHSPECS"];
const COPIED_VARIABLES: [&str; 4] = ["GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG", "GIT_CONFIG_NOSYSTEM"];
/// The variables that name who a commit git makes names as its author and committer.
pub const IDENTITY_VARIABLES: [&str; 6] = ["GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_AUTHOR_DATE", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "GIT_COMMITTER_DATE"];

/// Split an environment into what is left without the variables naming a command's repository,
/// settings or template, and those variables with copies of the ones naming its settings files and
/// its author and committer.
pub fn take_environment(environ: &Environment) -> (Environment, Environment) {
    let mut left = environ.clone();
    let mut taken: Environment = COPIED_VARIABLES.iter().chain(&IDENTITY_VARIABLES).filter_map(|name| environ.get(*name).map(|value| (name.to_string(), value.clone()))).collect();
    for (name, value) in environ {
        let moved = LOCATION_VARIABLES.contains(&name.as_str()) || SETTINGS_VARIABLES.contains(&name.as_str()) || name == TEMPLATE_VARIABLE
            || PATHSPEC_VARIABLES.contains(&name.as_str()) || UNREAD_VARIABLES.contains(&name.as_str())
            || NUMBERED_SETTINGS.iter().any(|prefix| name.starts_with(prefix));
        if moved {
            left.remove(name);
            taken.insert(name.clone(), value.clone());
        }
    }
    (left, taken)
}
