//! The fingerprint of the programs a repository's own git settings start: its own program-running
//! settings, its own hooks but saw's, the files around them, and the same of every repository it
//! reaches. Nothing in the folder is run.

mod files;
mod hooks_run_from;
mod reached;
mod repository;

use std::fs;
use std::path::{Path, PathBuf};

use saw_utils::json::writing::{to_string, Style};
use sha2::{Digest, Sha256};

use super::exec_keys::{subsection, ExecKey, Runs};
use super::paths;
use super::Environment;
use crate::command_typing::command_line::shell_words;
use crate::command_typing::tables::table;

pub(super) use reached::read;

const ALIAS_SECTION: &str = "alias.";
const BOOLEAN_WORDS: [&str; 9] = ["true", "false", "yes", "no", "on", "off", "1", "0", ""];
const EXT_PREFIX: &str = "ext::";
const SETTING: &str = "setting";
const HOOKS_FOLDER: &str = "hooks";
const HOOK: &str = "hook";
const HOOK_LINK: &str = "hook-link";
const REACHED: &str = "reached";
const PROMISOR: &str = "promisor";
const REACHED_PARTS: usize = 3;
const RUN: [&str; 3] = [SETTING, HOOK, HOOK_LINK];
const COMPACT_KEEPING_NON_ASCII: Style = Style { indent: None, compact_separators: true, ensure_ascii: false };

/// The programs one repository's own settings start, as sorted entries: `["setting", scope, key,
/// value]`, `["promisor", scope, key, value]`, `["hooks", folder]`, `["hook", name, sha256]` and the
/// files around them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    /// The repository's common git directory, every link resolved: the key it is kept under.
    pub repository: PathBuf,
    /// The folder to name it by: the top of its working tree, or its git directory without one.
    pub folder: PathBuf,
    pub entries: Vec<Vec<String>>,
    /// Whether git, for this command, runs the hooks of the folder the entries cover: always but for
    /// a relative hooks folder git resolves against another folder.
    pub covers_the_hooks_git_runs: bool,
}

impl Fingerprint {
    /// Tell whether the repository's own settings start no program at all: no setting and no hook.
    pub fn is_empty(&self) -> bool {
        !self.entries.iter().any(|entry| own_part(entry).first().is_some_and(|tag| RUN.contains(&tag.as_str())))
    }

    /// Tell whether the repository fetches objects it lacks from a remote its own settings name.
    pub fn fetches_missing_objects(&self) -> bool {
        self.entries.iter().any(|entry| own_part(entry).first().is_some_and(|tag| tag == PROMISOR))
    }

    /// Tell whether nothing is there to keep: no program, and no remote it fetches objects it lacks from.
    pub fn has_nothing_to_keep(&self) -> bool {
        self.is_empty() && !self.fetches_missing_objects()
    }

    /// Give the sha256, in hex, of the entries written as compact JSON.
    pub fn digest(&self) -> String {
        hex(&Sha256::digest(to_string(&self.entries, COMPACT_KEEPING_NON_ASCII).unwrap_or_default().as_bytes()))
    }

    /// Name what the settings start, in order, in a person's words: each setting's key and each hook
    /// by name, those of a repository reached with its folder.
    pub fn named(&self) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        for entry in &self.entries {
            let part = own_part(entry);
            let name = match part.first().map(String::as_str) {
                Some(SETTING | PROMISOR) => part.get(2).cloned(),
                Some(HOOK | HOOK_LINK) => part.get(1).map(|name| format!("the {name} hook")),
                _ => None,
            };
            let name = match entry.first().map(String::as_str) {
                Some(REACHED) => name.map(|name| format!("{name} in {}", entry[2])),
                _ => name,
            };
            if let Some(name) = name.filter(|name| !names.contains(name)) {
                names.push(name);
            }
        }
        names
    }

    /// Name the hooks folder whose files are in the fingerprint, none without one.
    pub fn hooks_folder(&self) -> Option<&str> {
        self.entries.iter().find(|entry| entry.first().is_some_and(|tag| tag == HOOKS_FOLDER)).and_then(|entry| entry.get(1)).map(String::as_str)
    }
}

/// Tell whether a setting's value starts a program, by its rule and key. Git takes a yes or no word with a space beside it
/// for a program.
pub(super) fn runs_a_program(rule: &ExecKey, key: &str, value: &str, environ: &Environment) -> bool {
    let text = value.trim();
    let lowered = text.to_lowercase();
    match rule.runs {
        Runs::HooksDirectory => !text.is_empty(),
        Runs::EnablesTransport => !text.is_empty() && lowered != "never",
        Runs::UnlessBoolean => !BOOLEAN_WORDS.contains(&value.to_lowercase().as_str()),
        Runs::AfterBang if key.to_lowercase().starts_with(ALIAS_SECTION) => alias_starts_a_program(text),
        Runs::AfterBang => text.starts_with('!'),
        Runs::ExtTransport => subsection(key).is_some_and(|sub| sub.to_lowercase().starts_with(EXT_PREFIX)),
        Runs::ExtAddress => lowered.starts_with(EXT_PREFIX),
        Runs::AbsolutePath => !text.is_empty() && Path::new(&paths::expand_user(text, environ)).is_absolute(),
        Runs::Command => !text.is_empty(),
    }
}

/// Tell whether an alias may start a program: a shell command, git options before its subcommand, or a value not read for certain.
fn alias_starts_a_program(text: &str) -> bool {
    text.starts_with('!') || shell_words(text).is_none_or(|words| words.first().is_none_or(|first| first.starts_with('-')))
}

/// Read the bytes of the hook saw installs at a path in its own template, none without one.
pub(super) fn saws_own_hook(rel: &Path, environ: &Environment) -> Option<Vec<u8>> {
    let config = match environ.get("XDG_CONFIG_HOME").filter(|value| !value.is_empty()) {
        Some(config) => PathBuf::from(config),
        None => PathBuf::from(paths::home_folder(environ)?).join(".config"),
    };
    let folder = table("saws_own_hooks_folder").iter().fold(config, |path, part| path.join(part));
    let path = folder.join(rel);
    fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_file()).then(|| fs::read(&path).ok()).flatten()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Give the part of an entry that names what one repository starts: past the repository and folder
/// of an entry from a repository reached.
fn own_part(entry: &[String]) -> &[String] {
    match entry.first().map(String::as_str) {
        Some(REACHED) => entry.get(REACHED_PARTS..).unwrap_or_default(),
        _ => entry,
    }
}
