//! What the stand-in's tests share: running the built stand-in and other programs in a sandbox, and
//! scripts that stand in for git and saw.
#![allow(dead_code)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;

pub mod advisory_shelf;
pub mod branches;
pub mod editor;
pub mod hooked_repository;
pub mod kept;
pub mod loader_sample;
pub mod payload_repository;
pub mod running;
pub mod upstream;

pub use running::*;

const STANDIN_ASKING_A_SAW_PROGRAM: &str = "standin_asking_a_saw_program";

/// Find the stand-in that asks a scripted saw program in place of the engine, built with saw-cli's
/// examples.
pub fn standin_asking_a_saw_program() -> PathBuf {
    let built = Path::new(STANDIN).with_file_name("examples").join(STANDIN_ASKING_A_SAW_PROGRAM);
    assert!(built.is_file(), "{} is not built: `cargo test -p saw-cli` builds it with saw-cli's examples", built.display());
    built
}

/// Link the stand-in that asks a scripted saw program, in place of the engine, under a tool's name
/// in a folder of the sandbox.
pub fn linked_asking_a_saw_program_as(sandbox: &Isolated, tool: &str) -> PathBuf {
    let built = standin_asking_a_saw_program();
    let link = sandbox.folder("standin-asking-a-saw-program").unwrap().join(tool);
    if fs::symlink_metadata(&link).is_err() {
        std::os::unix::fs::symlink(built, &link).unwrap();
    }
    link
}

/// Write a script a shell runs.
pub fn script(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Take what a script wrote to its log since the last call, none when it did not run.
pub fn took(log: &Path) -> Option<String> {
    let text = fs::read_to_string(log).ok();
    let _ = fs::remove_file(log);
    text
}
