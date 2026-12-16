//! The settings of the remote a replay repository fetches the scanned repository's objects from.

use std::ffi::OsStr;
use std::path::Path;

use saw_utils::encodings::surrogate_escape::{decoded, encoded};
use saw_utils::shell_words::quote;

use crate::calls::SCANNED_REMOTE;
use crate::contexts::{Context, config_prefix};

const SETTING_ESCAPES: &[(u8, &[u8])] = &[(b'\\', b"\\\\"), (b'"', b"\\\""), (b'\n', b"\\n"), (b'\t', b"\\t")];

/// Write a value in double quotes, escaped for a git settings file.
fn setting_value(value: &[u8]) -> Vec<u8> {
    let mut out = vec![b'"'];
    for byte in value {
        match SETTING_ESCAPES.iter().find(|(raw, _)| raw == byte) {
            Some((_, escaped)) => out.extend_from_slice(escaped),
            None => out.push(*byte),
        }
    }
    out.push(b'"');
    out
}

/// Quote one word for the shell git starts an upload-pack through, None when it cannot be written back.
fn shell_word(word: &OsStr) -> Option<Vec<u8>> {
    encoded(&quote(&decoded(word.as_encoded_bytes())))
}

/// Write saw's hardened upload-pack command, which fetches nothing it lacks, None when a word cannot be quoted.
fn upload_pack(git: &Path, empty_hooks: &Path) -> Option<Vec<u8>> {
    let mut words = vec![git.as_os_str().to_os_string(), "--no-lazy-fetch".into()];
    words.extend(config_prefix(Context::Untrusted, empty_hooks));
    words.extend(["-c".into(), "uploadpack.allowFilter=true".into(), "upload-pack".into()]);
    Some(words.iter().map(|word| shell_word(word)).collect::<Option<Vec<_>>>()?.join(&b' '))
}

/// Write the settings of the remote a replay repository fetches what it lacks from, None when they cannot be written.
pub fn remote_settings(scanned: &Path, git: &Path, empty_hooks: &Path) -> Option<Vec<u8>> {
    let mut out = format!("[remote \"{SCANNED_REMOTE}\"]\n\turl = ").into_bytes();
    out.extend(setting_value(scanned.as_os_str().as_encoded_bytes()));
    out.extend(b"\n\tuploadpack = ");
    out.extend(setting_value(&upload_pack(git, empty_hooks)?));
    out.push(b'\n');
    Some(out)
}

/// Write the settings that make the remote a partial clone's promisor, fetched from without blobs.
pub fn partial_clone_settings() -> Vec<u8> {
    format!("[remote \"{SCANNED_REMOTE}\"]\n\tpromisor = true\n\tpartialclonefilter = blob:none\n").into_bytes()
}
