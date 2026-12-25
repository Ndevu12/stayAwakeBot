#![cfg(unix)]
//! The mark beside a placed copy of the stand-in turns its check on with no variable set, and a file
//! of the same name in the folder a command runs in changes nothing.

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::programs::placed_copy::turn_on_in;
use saw_platform::sandbox::{Isolated, plant_program};
use support::{real_git, run_in, sandbox_variables, variable, work_folder, Output, STANDIN};

/// Copy the stand-in under git's name in a folder of its own.
fn placed(sandbox: &Isolated) -> PathBuf {
    let copy = sandbox.folder("placed").unwrap().join("git");
    plant_program(&copy, fs::read(STANDIN).unwrap(), 0o755).unwrap();
    copy
}

fn clone_of_nothing(sandbox: &Isolated, copy: &Path) -> Output {
    let mut variables = sandbox_variables(sandbox);
    let real = real_git(sandbox);
    variables.extend([variable("PATH", real.parent().unwrap()), variable("SAW_REAL_GIT", real.clone())]);
    run_in(copy, &["clone", "/nothing-is-here", "arrived"], &work_folder(sandbox), &variables)
}

#[test]
fn only_the_mark_in_its_own_folder_turns_a_copy_on() {
    let sandbox = Isolated::new("standin-mark").unwrap();
    let copy = placed(&sandbox);
    turn_on_in(&work_folder(&sandbox)).unwrap();
    let off = clone_of_nothing(&sandbox, &copy).said();
    assert!(!off.contains("git did not run") && off.contains("nothing-is-here"), "{off}");
    turn_on_in(copy.parent().unwrap()).unwrap();
    let on = clone_of_nothing(&sandbox, &copy).said();
    assert!(on.contains("git did not run"), "{on}");
}
