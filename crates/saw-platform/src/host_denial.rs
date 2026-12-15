//! Reads back whether a saw harden denial is in place at a folder: an empty folder nothing may
//! write into, and who holds it.

use std::fs;
use std::path::Path;

use saw_utils::characters::{is_alpha, is_space};

use crate::env::Environment;

/// Who holds a denial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holder {
    /// The machine's administrator.
    Root,
    /// The account saw acts for.
    Operator,
    /// Another account.
    Other,
}

/// Tell who holds the denial at a path. Takes the path and the environment, which names the account
/// saw acts for. Returns the holder, if any.
pub fn held_by(path: &Path, env: &Environment) -> Option<Holder> {
    let found = fs::symlink_metadata(path).ok()?;
    if found.file_type().is_symlink() || !found.is_dir() {
        return None;
    }
    if !(immutable(path) && empty_folder(path)) {
        return None;
    }
    if cfg!(windows) {
        let owner = crate::windows_security::owner_sid(path);
        let acting = crate::windows_security::current_sid();
        return Some(match crate::windows_security::grade(owner.as_deref(), acting.as_deref()) {
            "root" => Holder::Root,
            "self" => Holder::Operator,
            _ => Holder::Other,
        });
    }
    let owner = owner_id(&found);
    if owner == Some(0) {
        return Some(Holder::Root);
    }
    if owner.is_some() && owner == crate::account::acting_uid(env) {
        return Some(Holder::Operator);
    }
    Some(Holder::Other)
}

/// Tell whether the denial at a path is saw's own, held by the administrator or by the account saw
/// acts for. Takes the path and the environment. Returns the answer.
pub fn held_by_us(path: &Path, env: &Environment) -> bool {
    matches!(held_by(path, env), Some(Holder::Root | Holder::Operator))
}

/// Tell whether a folder holds nothing. Takes the folder. Returns the answer, false when it cannot
/// be listed.
pub fn empty_folder(path: &Path) -> bool {
    fs::read_dir(path).is_ok_and(|mut entries| entries.next().is_none())
}

/// Read what `lsattr -d` printed. Takes its exit code and output. Returns whether the immutable
/// flag is set, false for anything that is not a flags field.
pub fn lsattr_says_immutable(code: Option<i32>, output: &str) -> bool {
    if code != Some(0) {
        return false;
    }
    let Some(flags) = output.split(is_space).find(|part| !part.is_empty()) else { return false };
    flags.chars().all(|c| is_alpha(c) || c == '-') && flags.contains('i')
}

/// Tell whether the immutable flag is set on a path, on Linux, macOS and Windows. Takes the path.
/// Returns the answer, false when it cannot be read.
pub fn immutable(path: &Path) -> bool {
    platform_immutable(path)
}

#[cfg(target_os = "linux")]
fn platform_immutable(path: &Path) -> bool {
    const LSATTR_PATHS: [&str; 3] = ["/usr/bin/lsattr", "/bin/lsattr", "/usr/sbin/lsattr"];
    let Some(tool) = LSATTR_PATHS.iter().map(Path::new).find(|candidate| executable_file(candidate)) else { return false };
    let invocation = crate::programs::Invocation {
        program: tool.to_path_buf(),
        args: vec!["-d".into(), "--".into()],
        paths: vec![path.as_os_str().to_os_string()],
        env: crate::env::process_environment().into_iter().collect(),
        timeout: std::time::Duration::from_secs(5),
        ..crate::programs::Invocation::default()
    };
    match crate::programs::run(&invocation) {
        Ok(done) => lsattr_says_immutable(done.code, &String::from_utf8_lossy(&done.stdout)),
        Err(_) => false,
    }
}

#[cfg(target_os = "macos")]
fn platform_immutable(path: &Path) -> bool {
    use std::os::macos::fs::MetadataExt;
    const USER_IMMUTABLE: u32 = 0x0000_0002;
    fs::symlink_metadata(path).is_ok_and(|found| found.st_flags() & USER_IMMUTABLE != 0)
}

#[cfg(windows)]
fn platform_immutable(path: &Path) -> bool {
    crate::windows_security::current_sid().is_some_and(|sid| crate::windows_security::write_denied(path, &sid))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn platform_immutable(_path: &Path) -> bool {
    false
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn executable_file(candidate: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    if !candidate.is_file() {
        return false;
    }
    let Ok(text) = std::ffi::CString::new(candidate.as_os_str().as_bytes()) else { return false };
    // SAFETY: the text is a NUL-terminated copy that lives across the call.
    unsafe { libc::access(text.as_ptr(), libc::X_OK) == 0 }
}

#[cfg(unix)]
fn owner_id(found: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    Some(found.uid())
}

#[cfg(not(unix))]
fn owner_id(_found: &fs::Metadata) -> Option<u32> {
    None
}
