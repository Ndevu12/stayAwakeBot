#![cfg(unix)]
//! The stand-in runs the real git or saw a setting names by a full path. For a setting that is not a
//! full path it finds the program on PATH and says once which setting it did not use.

mod support;

use std::ffi::OsString;
use std::path::Path;

use saw_platform::sandbox::Isolated;
use support::{linked_as, linked_asking_a_saw_program_as, real_git, run_in, sandbox_variables, script, took, variable, work_folder, Output};

fn as_git(sandbox: &Isolated, here: &Path, path: &Path, real_git_setting: impl Into<OsString>) -> Output {
    let mut variables = sandbox_variables(sandbox);
    variables.extend([variable("PATH", path), variable("SAW_REAL_GIT", real_git_setting)]);
    run_in(&linked_as(sandbox, "git"), &["--version"], here, &variables)
}

fn times_named(output: &Output, setting: &str) -> usize {
    output.said().matches(setting).count()
}

fn plant(at: &Path, marker: &Path) {
    script(at, &format!("#!/bin/sh\necho planted >> {marker:?}\n"));
}

#[test]
fn a_real_git_setting_that_is_not_a_full_path_is_not_run_and_the_git_on_path_is() {
    let sandbox = Isolated::new("standin-full-path-relative-git").unwrap();
    let (git, here) = (real_git(&sandbox), work_folder(&sandbox));
    let marker = here.join("planted.log");
    plant(&here.join("planted-git"), &marker);
    let expected = run_in(&git, &["--version"], &here, &sandbox_variables(&sandbox)).stdout;
    for setting in ["planted-git", "./planted-git"] {
        let through = as_git(&sandbox, &here, git.parent().unwrap(), setting);
        assert!(through.success(), "{setting}: {}", through.said());
        assert_eq!(through.stdout, expected, "{setting}");
        assert_eq!(times_named(&through, "SAW_REAL_GIT"), 1, "{}", through.said());
        assert_eq!(took(&marker), None, "{setting}: the planted program ran");
    }
}

#[test]
fn a_real_git_setting_that_is_a_full_path_still_wins_over_path() {
    let sandbox = Isolated::new("standin-full-path-full-git").unwrap();
    let (git, here) = (real_git(&sandbox), work_folder(&sandbox));
    let on_path = sandbox.folder("on-path").unwrap();
    let marker = here.join("planted.log");
    plant(&on_path.join("git"), &marker);
    let through = as_git(&sandbox, &here, &on_path, git.clone());
    assert!(through.success(), "{}", through.said());
    assert_eq!(through.stdout, run_in(&git, &["--version"], &here, &sandbox_variables(&sandbox)).stdout);
    assert_eq!(times_named(&through, "SAW_REAL_GIT"), 0);
    assert_eq!(took(&marker), None, "the git on PATH ran");
}

#[test]
fn a_saw_setting_that_is_not_a_full_path_is_not_run_and_the_saw_on_path_is() {
    let sandbox = Isolated::new("standin-full-path-relative-saw").unwrap();
    let here = work_folder(&sandbox);
    let on_path = sandbox.folder("on-path").unwrap();
    let (planted_log, on_path_log, real_log) = (here.join("planted.log"), here.join("on-path.log"), here.join("real.log"));
    script(&here.join("fake-saw"), &format!("#!/bin/sh\necho \"$@\" >> {planted_log:?}\nexit 1\n"));
    script(&on_path.join("saw"), &format!("#!/bin/sh\necho \"$@\" >> {on_path_log:?}\necho '{{\"passthrough\":true,\"reason\":\"the command brings no files in\"}}'\n"));
    script(&here.join("real-git"), &format!("#!/bin/sh\necho \"$@\" >> {real_log:?}\n"));
    for setting in ["fake-saw", "./fake-saw"] {
        for log in [&planted_log, &on_path_log, &real_log] {
            took(log);
        }
        let mut variables = sandbox_variables(&sandbox);
        variables.extend([
            variable("SAW_REAL_GIT", here.join("real-git")),
            variable("SAW_BIN", setting),
            variable("PATH", &on_path),
            variable("SAW_GOVERN_HOLDING", here.join("holding")),
        ]);
        let through = run_in(&linked_asking_a_saw_program_as(&sandbox, "git"), &["pull"], &here, &variables);
        assert!(!planted_log.exists(), "{setting}: the saw named by a path that is not a full one ran");
        assert!(took(&on_path_log).unwrap_or_default().contains("govern"), "{setting}: {}", through.said());
        assert_eq!(times_named(&through, "SAW_BIN"), 1, "{setting}: {}", through.said());
    }
}
