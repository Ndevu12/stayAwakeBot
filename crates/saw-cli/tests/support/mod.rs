//! What the stand-in's tests share: the built stand-in linked as `git` or `gh` in a sandbox,
//! scripts that stand in for git and saw, and running a program with a given environment.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_platform::programs::{Asker, FolderAsker};
use saw_platform::sandbox::Isolated;

pub mod editor;
pub mod kept;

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

/// Make the sandbox's working folder, every link resolved.
pub fn work_folder(sandbox: &Isolated) -> PathBuf {
    fs::canonicalize(sandbox.folder("work").unwrap()).unwrap()
}

/// Link the built stand-in under a tool's name in a folder of the sandbox.
pub fn linked_as(sandbox: &Isolated, tool: &str) -> PathBuf {
    let link = sandbox.folder("standin").unwrap().join(tool);
    if fs::symlink_metadata(&link).is_err() {
        std::os::unix::fs::symlink(STANDIN, &link).unwrap();
    }
    link
}

/// Write a script a shell runs.
pub fn script(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Find the git the sandbox's PATH names that is not a stand-in.
pub fn real_git(sandbox: &Isolated) -> PathBuf {
    saw_git::real_git(sandbox.sandbox().env().os_variables()).expect("a git that is not a stand-in on PATH")
}

/// Give the sandbox's PATH.
pub fn sandbox_path(sandbox: &Isolated) -> OsString {
    sandbox.sandbox().env().os_variables().get(&OsString::from("PATH")).cloned().unwrap_or_default()
}

/// Give the sandbox's own folders as variables, PATH left out.
pub fn sandbox_variables(sandbox: &Isolated) -> Vec<(OsString, OsString)> {
    sandbox.sandbox().env().os_variables().iter().filter(|(name, _)| *name != "PATH").map(|(name, value)| (name.clone(), value.clone())).collect()
}

/// Run a program in a folder with exactly these variables, and wait for it.
pub fn run_in(program: &Path, args: &[&str], folder: &Path, variables: &[(OsString, OsString)]) -> Output {
    run_within(program, args, folder, variables, TIME_LIMIT).expect("the program ran and finished in time")
}

/// Run a program in a folder with exactly these variables, none when it did not start or finish
/// within the time given.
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

/// Take what a script wrote to its log since the last call, none when it did not run.
pub fn took(log: &Path) -> Option<String> {
    let text = fs::read_to_string(log).ok();
    let _ = fs::remove_file(log);
    text
}
