//! Sorts a hooks folder's support file into what it is to the shell that runs the hooks, and reads
//! the parts of it the sorting and the fingerprint need.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use saw_platform::files::may_execute;
use sha2::{Digest, Sha256};
use saw_utils::encodings::hex::lower_hex;

/// The most bytes of a file read to tell what it is.
pub const HEAD_BYTES: u64 = 1024;
/// The largest file whose whole content is fingerprinted.
pub const MAX_DIGEST_FILE: u64 = 64 << 20;

const SHELL_SUFFIXES: [&str; 5] = [".sh", ".bash", ".zsh", ".ksh", ".dash"];
const PROGRAM_SUFFIXES: [&str; 14] =
    [".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".py", ".rb", ".pl", ".php", ".lua", ".tcl", ".awk", ".ps1"];
const LEADING_BYTES: [u8; 7] = [0xef, 0xbb, 0xbf, b' ', b'\t', b'\r', b'\n'];

/// What a support file is to the hooks beside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupportKind {
    /// Not text: only its leading text and its fingerprint count.
    Binary,
    /// Shell code a hook may source or run.
    Shell,
    /// A program in another language a hook may run.
    Program,
    /// Text no hook runs: only its fingerprint counts.
    Notes,
}

pub(super) fn is_regular_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|found| found.is_file())
}

/// Read the first bytes of a regular file. Takes the path and how many bytes. Returns them, or
/// None for anything other than a readable regular file.
pub fn read_head(path: &Path, limit: u64) -> Option<Vec<u8>> {
    if !is_regular_file(path) {
        return None;
    }
    let mut head = Vec::new();
    File::open(path).ok()?.take(limit).read_to_end(&mut head).ok()?;
    Some(head)
}

/// Fingerprint the whole of a regular file no larger than the limit, as `sha256:size`. Takes the
/// path. Returns the fingerprint, none for a larger, missing or unreadable file.
pub fn digest_file(path: &Path) -> Option<String> {
    if !is_regular_file(path) || fs::metadata(path).ok()?.len() > MAX_DIGEST_FILE {
        return None;
    }
    let mut hasher = Sha256::new();
    let mut size = 0usize;
    let mut file = File::open(path).ok()?;
    let mut chunk = vec![0u8; 1 << 20];
    loop {
        let read = file.read(&mut chunk).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&chunk[..read]);
        size += read;
    }
    let hex: String = lower_hex(&hasher.finalize());
    Some(format!("{hex}:{size}"))
}

/// Give a file name's last suffix, lower-cased, leading dots ignored, as Python's `Path.suffix`
/// reads it. Takes the path. Returns the suffix, empty for none.
fn lower_suffix(path: &Path) -> String {
    let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    let name = name.trim_start_matches('.');
    name.rfind('.').map(|at| name[at..].to_lowercase()).unwrap_or_default()
}

/// Sort a support file from its head, its name and its mode. Takes the path, whether the folder's
/// executable bits mean anything, and the judge of whether a `#!` line names a shell. Returns its
/// kind.
pub fn support_kind(path: &Path, exec_bit_meaningful: bool, shebang_is_shell: &dyn Fn(&str) -> bool) -> SupportKind {
    let Some(head) = read_head(path, HEAD_BYTES).filter(|head| !head.contains(&0)) else {
        return SupportKind::Binary;
    };
    let start = head.iter().position(|byte| !LEADING_BYTES.contains(byte)).unwrap_or(head.len());
    if head[start..].starts_with(b"#!") {
        return if shebang_is_shell(&String::from_utf8_lossy(&head)) { SupportKind::Shell } else { SupportKind::Program };
    }
    let suffix = lower_suffix(path);
    if SHELL_SUFFIXES.contains(&suffix.as_str()) {
        return SupportKind::Shell;
    }
    if PROGRAM_SUFFIXES.contains(&suffix.as_str()) {
        return SupportKind::Program;
    }
    if suffix.is_empty() && exec_bit_meaningful && may_execute(path) {
        return SupportKind::Shell;
    }
    SupportKind::Notes
}
