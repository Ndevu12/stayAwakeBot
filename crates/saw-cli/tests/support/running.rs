//! Runs the built stand-in and other programs in a sandbox with a given environment, on every system.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::env::consts::EXE_SUFFIX;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_platform::programs::placed_link::place_link;
use saw_platform::programs::{Asker, FolderAsker};
use saw_platform::sandbox::Isolated;
use saw_platform::system_programs::windows_system_root;

pub const STANDIN: &str = env!("CARGO_BIN_EXE_saw-git-standin");
const TIME_LIMIT: Duration = Duration::from_secs(120);

/// What a program did: its exit code, none when a signal ended it, and what it wrote.
pub struct Output {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Output {
    /// Tell whether the program ended with 0.
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }

    /// Give what the program wrote to stderr, as text.
    pub fn said(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

/// Give the file name a program has on this system.
pub fn program_file(program: &str) -> String {
    format!("{program}{EXE_SUFFIX}")
}

/// Give a sandbox path the way a person names it on Windows, without the `\\?\` git cannot open.
#[cfg(windows)]
fn as_git_takes(path: PathBuf) -> PathBuf {
    path.to_str().and_then(|text| text.strip_prefix(r"\\?\")).map_or_else(|| path.clone(), PathBuf::from)
}

#[cfg(not(windows))]
fn as_git_takes(path: PathBuf) -> PathBuf {
    path
}

/// Make a folder in the sandbox, every link resolved.
pub fn folder_in(sandbox: &Isolated, relative: &str) -> PathBuf {
    as_git_takes(fs::canonicalize(sandbox.folder(relative).unwrap()).unwrap())
}

/// Make the sandbox's working folder, every link resolved.
pub fn work_folder(sandbox: &Isolated) -> PathBuf {
    folder_in(sandbox, "work")
}

/// Link the built stand-in under a tool's name in a folder of the sandbox.
pub fn linked_as(sandbox: &Isolated, tool: &str) -> PathBuf {
    let link = folder_in(sandbox, "standin").join(program_file(tool));
    if fs::symlink_metadata(&link).is_err() {
        place_link(Path::new(STANDIN), &link).unwrap();
    }
    link
}

/// Find the git the sandbox's PATH names that is not a stand-in.
pub fn real_git(sandbox: &Isolated) -> PathBuf {
    saw_git::real_git(sandbox.sandbox().env().os_variables()).expect("a git that is not a stand-in on PATH")
}

/// Give the sandbox's PATH.
pub fn sandbox_path(sandbox: &Isolated) -> OsString {
    sandbox.sandbox().env().os_variables().get(&OsString::from("PATH")).cloned().unwrap_or_default()
}

/// Give the sandbox's own folders as variables, PATH left out, and the folder Windows programs find the system by.
pub fn sandbox_variables(sandbox: &Isolated) -> Vec<(OsString, OsString)> {
    let own = sandbox.sandbox().env().os_variables().iter().filter(|(name, _)| *name != "PATH");
    let system = cfg!(windows).then(|| variable("SystemRoot", windows_system_root()));
    own.map(|(name, value)| (name.clone(), as_git_takes(value.into()).into_os_string())).chain(system).collect()
}

/// Run a program in a folder with exactly these variables, PATH as given, and wait for it.
pub fn run_as_typed(program: &Path, args: &[&str], folder: &Path, variables: &[(OsString, OsString)]) -> Output {
    let Some((_, path)) = variables.iter().rev().find(|(name, _)| name == "PATH") else { return run_in(program, args, folder, variables) };
    let assignment = format!("PATH={}", path.to_str().expect("a PATH in UTF-8"));
    let words: Vec<&str> = [assignment.as_str(), program.to_str().expect("a program path in UTF-8")].into_iter().chain(args.iter().copied()).collect();
    run_in(Path::new("/usr/bin/env"), &words, folder, variables)
}

/// Run a program in a folder with these variables, PATH as saw hands it a program, and wait for it.
pub fn run_in(program: &Path, args: &[&str], folder: &Path, variables: &[(OsString, OsString)]) -> Output {
    run_within(program, args, folder, variables, TIME_LIMIT).expect("the program ran and finished in time")
}

/// Run a program in a folder with these variables, PATH as saw hands it a program, none when it did
/// not start or finish within the time given.
pub fn run_within(program: &Path, args: &[&str], folder: &Path, variables: &[(OsString, OsString)], limit: Duration) -> Option<Output> {
    let asker = FolderAsker {
        folder: folder.to_path_buf(),
        environment: variables.iter().cloned().collect::<BTreeMap<_, _>>(),
        input: None,
        timeout: limit,
    };
    let argv: Vec<String> = std::iter::once(program.display().to_string()).chain(args.iter().map(|arg| arg.to_string())).collect();
    let done = asker.ask(&argv)?;
    Some(Output { code: done.code, stdout: done.stdout, stderr: done.stderr })
}

/// Pair a variable's name with its value.
pub fn variable(name: &str, value: impl Into<OsString>) -> (OsString, OsString) {
    (OsString::from(name), value.into())
}
