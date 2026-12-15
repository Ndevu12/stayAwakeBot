//! Reads the operator's git settings outside any repository, and the settings of one named file,
//! each entry with where it was set.

use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_platform::programs::Finished;
use saw_utils::program_text::{decoded_text, stripped};

use crate::allowlist::OPERATOR_ENVIRONMENT_READ;
use crate::operator_scopes::{path_of_git_bytes, there_but_unreadable};
use crate::settled_paths::settled_path;
use crate::{Context, Git, Request};

/// How long each settings question may take, as main allows.
const SETTINGS_TIMEOUT: Duration = Duration::from_secs(10);

/// One setting git printed, with the file it was set in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingEntry {
    pub origin: String,
    pub key: String,
    pub value: Option<String>,
    /// The settings file git names as where it was set, byte for byte, or none for a setting not set
    /// in a file or a file this system cannot name from git's bytes.
    pub file: Option<PathBuf>,
    /// Whether the key and the value above are git's own bytes: UTF-8 with no carriage return.
    pub exact: bool,
}

impl SettingEntry {
    /// Make a setting from text that is git's own: where it was set, its key and its value. A
    /// `file:` origin names the settings file. Takes them. Returns the setting.
    pub fn from_text(origin: &str, key: &str, value: Option<&str>) -> SettingEntry {
        SettingEntry {
            origin: origin.to_string(),
            key: key.to_string(),
            value: value.map(str::to_string),
            file: settings_file_named(origin.as_bytes()),
            exact: true,
        }
    }
}

/// The operator's settings a pattern matches, from its settings files and from its environment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OperatorSettings {
    pub files: Vec<SettingEntry>,
    pub environment: Vec<SettingEntry>,
}

/// The word `--show-origin` puts before the path of a settings file.
const FILE_ORIGIN: &[u8] = b"file:";

/// The scopes `--show-scope` names for the operator's settings files.
const FILE_SCOPES: &[&[u8]] = &[b"system", b"global"];
/// The scope `--show-scope` names for settings the environment gives.
const ENVIRONMENT_SCOPE: &[u8] = b"command";

/// Ask git one settings question outside any repository, untranslated, `--file` reading any file given.
pub(crate) fn settings_answer(git: &Git, file: Option<&Path>, args: &[&str]) -> Option<Finished> {
    let mut untranslated = git.inherited.clone();
    untranslated.insert("LC_ALL".into(), "C".into());
    let mut request = Request::new(Context::OperatorConfig, None, args);
    request.settings_file = file;
    request.env = Some(&untranslated);
    request.timeout = SETTINGS_TIMEOUT;
    git.run(&request).ok()
}

fn answered(git: &Git, file: &Path, args: &[&str]) -> Option<String> {
    answered_bytes(git, file, args).map(|printed| decoded_text(&printed))
}

fn answered_bytes(git: &Git, file: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let file = settled_path(file)?;
    if there_but_unreadable(&file) {
        return None;
    }
    let done = settings_answer(git, Some(&file), args)?;
    if git_could_not_read(&done.stderr, &file) {
        return None;
    }
    matches!(done.code, Some(0 | 1)).then_some(done.stdout)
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

/// List the operator's settings a pattern matches, read by git under the operator's own environment.
/// Returns them, or none when git could not read them.
pub fn operator_settings(git: &Git, pattern: &str) -> Option<OperatorSettings> {
    let mut asked = OPERATOR_ENVIRONMENT_READ.to_vec();
    asked.push(pattern);
    let done = settings_answer(git, None, &asked)?;
    if !matches!(done.code, Some(0 | 1)) {
        return None;
    }
    let fields: Vec<&[u8]> = done.stdout.split(|byte| *byte == 0).collect();
    let mut settings = OperatorSettings::default();
    for triple in fields.chunks_exact(3) {
        let entry = entry_from(triple[1], triple[2], None);
        match triple[0] {
            scope if FILE_SCOPES.contains(&scope) => settings.files.push(entry),
            ENVIRONMENT_SCOPE => settings.environment.push(entry),
            _ => return None,
        }
    }
    Some(settings)
}

/// List the settings one file holds, as `git config --file` prints them with `-z --show-origin`, in
/// git's order, each origin naming the file by the path given. Takes the file and the arguments
/// that follow `--show-origin`. Returns the entries, or none when git could not read the file.
pub fn file_settings_with_origin(git: &Git, file: &Path, args: &[&str]) -> Option<Vec<SettingEntry>> {
    let mut asked = vec!["config", "-z", "--show-origin"];
    asked.extend_from_slice(args);
    let printed = answered_bytes(git, file, &asked)?;
    let settled = origin_bytes(&settled_path(file)?);
    let fields: Vec<&[u8]> = printed.split(|byte| *byte == 0).collect();
    Some(fields.chunks_exact(2).map(|pair| entry_from(pair[0], pair[1], Some((&settled, file)))).collect())
}

/// Read one entry git printed, named by the given path when its origin is the settled file.
fn entry_from(origin: &[u8], field: &[u8], renamed: Option<(&[u8], &Path)>) -> SettingEntry {
    let (key, value) = match field.iter().position(|byte| *byte == b'\n') {
        Some(at) => (&field[..at], Some(&field[at + 1..])),
        None => (field, None),
    };
    let (origin, file) = match renamed {
        Some((settled, given)) if origin == settled => (origin_text(given), Some(given.to_path_buf())),
        _ => (decoded_text(origin), settings_file_named(origin)),
    };
    SettingEntry {
        origin,
        key: decoded_text(key),
        value: value.map(decoded_text),
        file,
        exact: is_text_as_printed(key) && value.is_none_or(is_text_as_printed),
    }
}

/// Write the origin git prints for a settings file read by `--file`. Takes the file. Returns the
/// origin.
fn origin_text(file: &Path) -> String {
    format!("file:{}", decoded_text(file.as_os_str().as_encoded_bytes()))
}

/// Write the origin git prints for a settings file read by `--file`, in git's bytes. Takes the
/// file. Returns the origin.
fn origin_bytes(file: &Path) -> Vec<u8> {
    [FILE_ORIGIN, file.as_os_str().as_encoded_bytes()].concat()
}

/// Tell whether decoding a field as text keeps git's bytes: it is UTF-8 and holds no carriage
/// return. Takes the field. Returns the answer.
fn is_text_as_printed(field: &[u8]) -> bool {
    std::str::from_utf8(field).is_ok() && !field.contains(&b'\r')
}

/// Name the settings file an origin names, in git's own bytes. Takes the origin. Returns the file,
/// or none for an origin that is not a file, or, on Windows, a path that is not UTF-8.
fn settings_file_named(origin: &[u8]) -> Option<PathBuf> {
    path_of_git_bytes(origin.strip_prefix(FILE_ORIGIN)?)
}

/// Tell whether a settings file turns a boolean setting on, as `git config --type=bool --get`
/// reads it. Takes the file and the key. Returns the answer, or none when git could not read it.
pub fn file_turns_on(git: &Git, file: &Path, key: &str) -> Option<bool> {
    let printed = answered(git, file, &["config", "--type=bool", "--get", key])?;
    Some(stripped(&printed) == "true")
}
