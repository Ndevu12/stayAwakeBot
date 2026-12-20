//! Reads the files a program-running setting's words name: each word git's shell would see, read as
//! a path relative to where git runs it, a whole path or one under the home folder.

use std::cell::Cell;
use std::fs;
use std::path::{Path, PathBuf};

use saw_utils::shell_words::{split, Splitting};
use sha2::{Digest, Sha256};

use super::super::exec_keys::{subsection, ExecKey, Runs};
use super::super::paths;
use super::{files, hex, Environment};

const NAMED_FILE: &str = "setting-file";
const EXT_PREFIX: &str = "ext::";
const BANG: &str = "!";
const SHELL_SPLITTING: Splitting = Splitting { operators: true, comments: false };
const OPERATOR_CHARACTERS: &str = "();<>|&";
const PARAMETERS_THE_COMMAND_IS_GIVEN: [&str; 12] = ["$1", "$2", "$3", "$4", "$5", "$6", "$7", "$8", "$9", "$@", "$*", "$#"];
const EXPANDED_BY_THE_SHELL: [char; 4] = ['$', '`', '*', '?'];
const DEEPEST_INNER_SCRIPT: usize = 3;

/// List every regular file the words of a program-running setting name from a base folder, each with
/// the sha256 of its bytes. An error for a value the shell would split in a way saw cannot follow.
pub(super) fn read(rule: &ExecKey, key: &str, value: &str, base: &Path, budget: &Cell<usize>, environ: &Environment) -> Result<Vec<Vec<String>>, String> {
    let Some(command) = command_line(rule, key, value) else { return Ok(Vec::new()) };
    let cannot_split = || format!("the value of {key} cannot be split into the words the shell runs");
    let mut found = Vec::new();
    for word in words_within(&command, 0).ok_or_else(cannot_split)? {
        let Some(path) = named_path(&word, base, environ).map_err(|()| cannot_split())? else { continue };
        let Ok(metadata) = fs::metadata(&path) else { continue };
        if !metadata.is_file() {
            continue;
        }
        files::count_one(budget, &path)?;
        let bytes = fs::read(&path).map_err(|error| format!("{} could not be read: {error}", path.display()))?;
        found.push(vec![NAMED_FILE.into(), key.into(), paths::real_path(&path).display().to_string(), hex(&Sha256::digest(&bytes))]);
    }
    Ok(found)
}

/// Give the command line a setting runs, none for a setting that names no command line.
fn command_line(rule: &ExecKey, key: &str, value: &str) -> Option<String> {
    let after_ext = |text: &str| text.get(EXT_PREFIX.len()..).filter(|_| text.to_lowercase().starts_with(EXT_PREFIX)).map(str::to_string);
    match rule.runs {
        Runs::HooksDirectory | Runs::EnablesTransport => None,
        Runs::ExtTransport => subsection(key).and_then(|sub| after_ext(&sub)),
        Runs::ExtAddress => after_ext(value.trim()),
        Runs::AfterBang => value.trim().strip_prefix(BANG).map(str::to_string),
        Runs::UnlessBoolean | Runs::AbsolutePath | Runs::Command => Some(value.to_string()),
    }
}

/// Split a command line into every word the shell sees, and a few levels down the words of each word
/// that holds a command line, kept whole too if the shell leaves it unchanged. None for one not split.
fn words_within(command: &str, depth: usize) -> Option<Vec<String>> {
    let words: Vec<String> = split(command, SHELL_SPLITTING).ok()?.iter().map(|word| word.as_str().map(str::to_string)).collect::<Option<_>>()?;
    let mut found = Vec::new();
    for word in words {
        let inner = (depth < DEEPEST_INNER_SCRIPT && word.contains(char::is_whitespace)).then(|| words_within(&word, depth + 1)).flatten();
        match inner {
            Some(inner) => {
                if !expanded_by_the_shell(&word) {
                    found.push(word);
                }
                found.extend(inner);
            }
            None => found.push(word),
        }
    }
    Some(found)
}

/// Read the path a word names, none for a word that names no file, or an error for one the shell
/// expands into text saw cannot know.
fn named_path(word: &str, base: &Path, environ: &Environment) -> Result<Option<PathBuf>, ()> {
    if word.is_empty() || word.chars().all(|c| OPERATOR_CHARACTERS.contains(c)) || PARAMETERS_THE_COMMAND_IS_GIVEN.contains(&word) {
        return Ok(None);
    }
    if expanded_by_the_shell(word) {
        return Err(());
    }
    if let Some(rest) = word.strip_prefix('~') {
        let home_named = rest.is_empty() || rest.starts_with('/');
        let home = paths::home_folder(environ).filter(|_| home_named).ok_or(())?;
        return Ok(Some(Path::new(&home).join(rest.trim_start_matches('/'))));
    }
    let path = Path::new(word);
    Ok(Some(if path.is_absolute() { path.to_path_buf() } else { base.join(path) }))
}

/// Tell whether the shell would turn a word into other text: a parameter, a command's output, a
/// pattern, braces, or `~` past its start.
fn expanded_by_the_shell(word: &str) -> bool {
    let pattern = word.find('[').is_some_and(|open| word[open..].contains(']'));
    let braces = word.len() > 1 && word.contains('{') && word.contains('}');
    let tilde_inside = word.char_indices().any(|(at, c)| c == '~' && at > 0);
    word.contains(EXPANDED_BY_THE_SHELL) || pattern || braces || tilde_inside
}
