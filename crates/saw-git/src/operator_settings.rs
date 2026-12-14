//! Reads the operator's git settings outside any repository: the entries a query matches, each with
//! where it was set, and whether a named settings file turns one setting on.

use std::path::Path;
use std::time::Duration;

use saw_utils::program_text::{decoded_text, stripped};

use crate::operator_scopes::{Scopes, operator_settings_files, there_but_unreadable};
use crate::settled_paths::settled_path;
use crate::{Context, Git, Request, prepare};

/// How long each settings question may take, as main allows.
const SETTINGS_TIMEOUT: Duration = Duration::from_secs(10);

/// One setting git printed: where it was set, its key, and its value, none for a key written
/// without one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingEntry {
    pub origin: String,
    pub key: String,
    pub value: Option<String>,
}

fn answered(git: &Git, file: Option<&Path>, args: &[&str]) -> Option<String> {
    let settled = match file {
        Some(file) => Some(settled_path(file)?),
        None => None,
    };
    let file = settled.as_deref();
    let mut untranslated = git.inherited.clone();
    untranslated.insert("LC_ALL".to_string(), "C".to_string());
    let mut request = Request::new(Context::OperatorConfig, None, args);
    request.settings_file = file;
    request.env = Some(&untranslated);
    request.timeout = SETTINGS_TIMEOUT;
    let unreadable = match file {
        Some(file) => there_but_unreadable(file),
        None => scope_file_unreadable(git, &request),
    };
    if unreadable {
        return None;
    }
    let done = git.run(&request).ok()?;
    if file.is_some_and(|file| git_could_not_read(&done.stderr, file)) {
        return None;
    }
    matches!(done.code, Some(0 | 1)).then(|| decoded_text(&done.stdout))
}

fn scope_file_unreadable(git: &Git, request: &Request) -> bool {
    let Some(program) = git.program.as_deref() else { return false };
    let Ok(invocation) = prepare(request, Some(program), &git.folders, &git.inherited) else { return false };
    let working_folder = invocation.cwd.clone().unwrap_or_else(|| git.folders.neutral.clone());
    let files = operator_settings_files(Scopes::of(&request.args), &invocation.env, program, &working_folder);
    files.iter().any(|file| settled_path(file).is_none_or(|settled| there_but_unreadable(&settled)))
}

/// The most bytes of one message git prints, its `warning: ` included.
const MOST_MESSAGE_BYTES: usize = 4095;

/// Tell whether git's untranslated standard error says it could not open a settings file, in the
/// words of git's `warn_on_fopen_errors`: `warning: unable to access '<file>': <reason>`, at the
/// start of the standard error or of one of its lines. The file is written in git's printed form:
/// each control character but a tab or a line break written `?`, and the message cut at git's
/// limit. Takes the standard error and the file named to git. Returns the answer.
pub fn git_could_not_read(stderr: &[u8], file: &Path) -> bool {
    let mut warning = b"warning: unable to access '".to_vec();
    warning.extend(file.as_os_str().as_encoded_bytes().iter().map(|byte| match byte {
        b'\t' | b'\n' => *byte,
        0..=0x1f | 0x7f => b'?',
        _ => *byte,
    }));
    warning.extend_from_slice(b"': ");
    warning.truncate(MOST_MESSAGE_BYTES);
    let after_line_break = [b"\n".as_slice(), &warning].concat();
    stderr.starts_with(&warning) || stderr.windows(after_line_break.len()).any(|window| window == after_line_break.as_slice())
}

/// List the settings `git config -z --show-origin` prints, in git's order. Takes the arguments
/// that follow `--show-origin`. Returns the entries, or none when git could not read the settings.
pub fn settings_with_origin(git: &Git, args: &[&str]) -> Option<Vec<SettingEntry>> {
    entries_read(git, None, args)
}

/// List the settings one file holds, as `git config --file` prints them with `-z --show-origin`, in
/// git's order, each origin naming the file by the path given. Takes the file and the arguments
/// that follow `--show-origin`. Returns the entries, or none when git could not read the file.
pub fn file_settings_with_origin(git: &Git, file: &Path, args: &[&str]) -> Option<Vec<SettingEntry>> {
    entries_read(git, Some(file), args)
}

/// Write the origin git prints for a settings file read by `--file`. Takes the file. Returns the
/// origin.
fn origin_text(file: &Path) -> String {
    format!("file:{}", decoded_text(file.as_os_str().as_encoded_bytes()))
}

fn entries_read(git: &Git, file: Option<&Path>, args: &[&str]) -> Option<Vec<SettingEntry>> {
    let mut asked = vec!["config", "-z", "--show-origin"];
    asked.extend_from_slice(args);
    let printed = answered(git, file, &asked)?;
    let renamed = file.and_then(|file| Some((origin_text(&settled_path(file)?), origin_text(file))));
    let fields: Vec<&str> = printed.split('\0').collect();
    Some(
        fields
            .chunks_exact(2)
            .map(|pair| {
                let (key, value) = match pair[1].split_once('\n') {
                    Some((key, value)) => (key, Some(value.to_string())),
                    None => (pair[1], None),
                };
                let origin = match &renamed {
                    Some((settled, given)) if pair[0] == settled => given.clone(),
                    _ => pair[0].to_string(),
                };
                SettingEntry { origin, key: key.to_string(), value }
            })
            .collect(),
    )
}

/// Tell whether a settings file turns a boolean setting on, as `git config --type=bool --get`
/// reads it. Takes the file and the key. Returns the answer, or none when git could not read it.
pub fn file_turns_on(git: &Git, file: &Path, key: &str) -> Option<bool> {
    let printed = answered(git, Some(file), &["config", "--type=bool", "--get", key])?;
    Some(stripped(&printed) == "true")
}
