//! Reads the operator's git settings outside any repository: the entries a query matches, each with
//! where it was set, and whether a named settings file turns one setting on.

use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_utils::program_text::{decoded_text, stripped};

use crate::operator_scopes::{Scopes, operator_settings_files, there_but_unreadable};
use crate::settled_paths::settled_path;
use crate::{Context, Git, Request, prepare};

/// How long each settings question may take, as main allows.
const SETTINGS_TIMEOUT: Duration = Duration::from_secs(10);

/// One setting git printed: where it was set, its key and its value as text, none for a key written
/// without one, with the settings file it was set in and whether the key and the value are git's
/// own bytes.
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

/// The word `--show-origin` puts before the path of a settings file.
const FILE_ORIGIN: &[u8] = b"file:";

fn answered(git: &Git, file: Option<&Path>, args: &[&str]) -> Option<String> {
    answered_bytes(git, file, args).map(|printed| decoded_text(&printed))
}

fn answered_bytes(git: &Git, file: Option<&Path>, args: &[&str]) -> Option<Vec<u8>> {
    let settled = match file {
        Some(file) => Some(settled_path(file)?),
        None => None,
    };
    let file = settled.as_deref();
    let mut untranslated = git.inherited.clone();
    untranslated.insert("LC_ALL".into(), "C".into());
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
    matches!(done.code, Some(0 | 1)).then_some(done.stdout)
}

fn scope_file_unreadable(git: &Git, request: &Request) -> bool {
    let Some(program) = git.program.as_deref() else { return false };
    let Ok(invocation) = prepare(request, Some(program), &git.folders, &git.inherited) else { return false };
    let files = operator_settings_files(Scopes::of(&request.args), &invocation.env, program);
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

/// Read the entries `git config -z --show-origin` prints, each field split from git's own bytes:
/// fields end at a NUL, and a key and its value are apart at the first line break. Each field's text
/// is decoded the way main decodes it, and the entry says whether its key and value are git's bytes
/// and names its settings file in git's bytes.
fn entries_read(git: &Git, file: Option<&Path>, args: &[&str]) -> Option<Vec<SettingEntry>> {
    let mut asked = vec!["config", "-z", "--show-origin"];
    asked.extend_from_slice(args);
    let printed = answered_bytes(git, file, &asked)?;
    let renamed = file.and_then(|file| Some((origin_bytes(&settled_path(file)?), file)));
    let fields: Vec<&[u8]> = printed.split(|byte| *byte == 0).collect();
    Some(
        fields
            .chunks_exact(2)
            .map(|pair| {
                let (key, value) = match pair[1].iter().position(|byte| *byte == b'\n') {
                    Some(at) => (&pair[1][..at], Some(&pair[1][at + 1..])),
                    None => (pair[1], None),
                };
                let (origin, file) = match renamed {
                    Some((ref settled, given)) if pair[0] == settled.as_slice() => (origin_text(given), Some(given.to_path_buf())),
                    _ => (decoded_text(pair[0]), settings_file_named(pair[0])),
                };
                SettingEntry {
                    origin,
                    key: decoded_text(key),
                    value: value.map(decoded_text),
                    file,
                    exact: is_text_as_printed(key) && value.is_none_or(is_text_as_printed),
                }
            })
            .collect(),
    )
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
    let path = origin.strip_prefix(FILE_ORIGIN)?;
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Some(PathBuf::from(std::ffi::OsStr::from_bytes(path)))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(path).ok().map(PathBuf::from)
    }
}

/// Tell whether a settings file turns a boolean setting on, as `git config --type=bool --get`
/// reads it. Takes the file and the key. Returns the answer, or none when git could not read it.
pub fn file_turns_on(git: &Git, file: &Path, key: &str) -> Option<bool> {
    let printed = answered(git, Some(file), &["config", "--type=bool", "--get", key])?;
    Some(stripped(&printed) == "true")
}
