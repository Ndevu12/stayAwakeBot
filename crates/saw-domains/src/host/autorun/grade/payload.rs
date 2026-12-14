//! Finds the code an entry runs: the payload path past a trusted interpreter, its text, the shell
//! lines around it, and whether its name claims an organisation its path contradicts.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use saw_platform::files::{open_regular, Disk, Follow};
use saw_utils::characters::lowercase_text;
use saw_utils::invocation::resolve_invocation;
use saw_utils::patterns::{Pattern, PatternError};

use super::super::entry::{AutorunEntry, GIT_HOOK};
use super::shell_code::{command_argvs, shell_code_args};
use super::shell_lines::shell_command_lines;
use super::spawned::{spawned_shell_lines, LEADING_NOISE};
use super::words::{as_words, compiled};

const MAX_REFERENCED: u64 = 256 * 1024;
const VENDOR_NAMESPACES: [&str; 5] = ["com", "org", "net", "io", "co"];
const SHELL_SUFFIXES: [&str; 4] = [".sh", ".bash", ".zsh", ".ksh"];
static SHEBANG_SHELL: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"^#!.*\b(?:sh|bash|zsh|dash|ksh)\b"));

/// Give the path of the code an entry runs: the script when an interpreter is the program, else the
/// program. Takes the entry. Returns the path, or None.
pub fn payload_path(entry: &AutorunEntry) -> Option<String> {
    resolve_invocation(&as_words(&entry.argv)).payload_path.map(|path| path.with_surrogates_replaced())
}

/// Tell whether an entry's program is an interpreter running a separate script, whose text is read
/// even when the interpreter is trusted. Takes the entry. Returns the answer.
pub fn launched_via_interpreter(entry: &AutorunEntry) -> bool {
    !entry.argv.is_empty() && payload_path(entry).is_some_and(|payload| payload != entry.argv[0])
}

/// Name the organisation a launch item's reverse-DNS name claims. Takes the entry. Returns the
/// name, lower-cased, or None.
pub fn claimed_vendor(entry: &AutorunEntry) -> Option<String> {
    let stem = python_stem(&entry.path);
    let parts: Vec<&str> = stem.split('.').collect();
    (parts.len() > 2 && VENDOR_NAMESPACES.contains(&lowercase_text(parts[0]).as_str())).then(|| lowercase_text(parts[1]))
}

/// Give a path's name without its last suffix, as `PurePath.stem` does. Takes the path. Returns it.
fn python_stem(path: &Path) -> String {
    let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    match name.rfind('.') {
        Some(at) if at > 0 && at < name.len() - 1 => name[..at].to_string(),
        _ => name,
    }
}

/// Say why what an entry runs cannot be what its name claims: it names an organisation, and runs a
/// path that does not name it and that this account could write. Takes the entry and the disk.
/// Returns the reason, or None.
pub fn contradicts_its_name(entry: &AutorunEntry, disk: &dyn Disk) -> Option<String> {
    let vendor = claimed_vendor(entry)?;
    let payload = payload_path(entry).filter(|payload| !payload.is_empty())?;
    if lowercase_text(&payload).contains(&vendor) || !user_could_place(Path::new(&payload), disk) {
        return None;
    }
    Some(format!("claims {vendor} but runs a path anyone can write"))
}

/// Tell whether this account could place what sits at a path, asking its nearest existing ancestor.
/// Takes the path and the disk. Returns the answer.
fn user_could_place(path: &Path, disk: &dyn Disk) -> bool {
    let exists = |at: &Path| disk.size(&at.to_string_lossy()).is_some();
    let mut at = path.to_path_buf();
    while !exists(&at) {
        let parent = python_parent(&at);
        if parent == at {
            break;
        }
        at = parent;
    }
    disk.user_may_write(&at.to_string_lossy())
}

/// Give a path's parent as `PurePath.parent` does: `.` for a bare name, itself at a root. Takes the
/// path. Returns the parent.
fn python_parent(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        Some(_) => PathBuf::from("."),
        None => path.to_path_buf(),
    }
}

/// Tell whether a shell runs an entry's payload, by its invocation, its name or its `#!`
/// line. Takes the entry and the payload's text. Returns the answer.
fn runs_as_shell(entry: &AutorunEntry, referenced: &str) -> Result<bool, PatternError> {
    if resolve_invocation(&as_words(&entry.argv)).is_posix_shell {
        return Ok(true);
    }
    if payload_path(entry).is_some_and(|payload| SHELL_SUFFIXES.iter().any(|suffix| lowercase_text(&payload).ends_with(suffix))) {
        return Ok(true);
    }
    compiled(&SHEBANG_SHELL)?.is_match_at_start(referenced.trim_start_matches(LEADING_NOISE))
}

/// List the shell command lines of an entry, each one separate: the code of each `-c`, each
/// declared line with that code blanked, and the payload's text for a shell script or the commands
/// it spawns for any other program. Takes the entry and the payload's text. Returns them.
pub fn shell_context_text(entry: &AutorunEntry, referenced: &str) -> Result<Vec<String>, PatternError> {
    let (mut parts, mut seen_code) = (Vec::new(), Vec::new());
    for line_argv in command_argvs(entry) {
        let code_args = shell_code_args(&line_argv);
        for code in &code_args {
            parts.extend(shell_command_lines(code)?);
        }
        seen_code.extend(code_args);
    }
    let joined = vec![entry.argv.join(" ")];
    let lines = if entry.shell_lines.is_empty() { &joined } else { &entry.shell_lines };
    for line in lines {
        let mut line = line.clone();
        for code in &seen_code {
            line = line.replace(code.as_str(), " ");
        }
        parts.push(line);
    }
    if !referenced.is_empty() && entry.location != GIT_HOOK {
        if runs_as_shell(entry, referenced)? {
            parts.push(referenced.to_string());
        } else {
            parts.extend(spawned_shell_lines(referenced)?);
        }
    }
    Ok(parts)
}

/// Read the start of an entry's payload, when it is an absolute path to a regular file, decoded as
/// UTF-8 with each bad sequence replaced. Takes the entry and the disk. Returns the text, or empty.
pub fn referenced_text(entry: &AutorunEntry, disk: &dyn Disk) -> String {
    let payload = disk.expand_user(&payload_path(entry).unwrap_or_default());
    let path = Path::new(&payload);
    if !path.is_absolute() || !disk.is_regular_file(&payload) {
        return String::new();
    }
    let Ok((file, _)) = open_regular(path, Follow::Links, None) else { return String::new() };
    let mut bytes = Vec::new();
    if file.take(MAX_REFERENCED).read_to_end(&mut bytes).is_err() {
        return String::new();
    }
    String::from_utf8_lossy(&bytes).into_owned()
}
