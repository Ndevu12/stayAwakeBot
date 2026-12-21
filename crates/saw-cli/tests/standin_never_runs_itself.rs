#![cfg(unix)]
//! A stand-in that SAW_REAL_GIT or SAW_REAL_GH names is passed over, and the program on PATH runs.

mod support;

use std::fs;
use std::time::Duration;

use saw_platform::sandbox::Isolated;
use support::{linked_as, run_within, sandbox_variables, script, took, variable, work_folder};

#[test]
fn a_setting_that_names_a_standin_is_passed_over_for_the_program_on_path() {
    for (tool, setting) in [("git", "SAW_REAL_GIT"), ("gh", "SAW_REAL_GH")] {
        let sandbox = Isolated::new("standin-never-runs-itself").unwrap();
        let dir = work_folder(&sandbox);
        let on_path = dir.join("bin");
        fs::create_dir_all(&on_path).unwrap();
        let log = dir.join("real.log");
        script(&on_path.join(tool), &format!("#!/bin/sh\necho \"$@\" >> {log:?}\n"));
        let standin = linked_as(&sandbox, tool);
        let mut variables = sandbox_variables(&sandbox);
        variables.extend([variable(setting, standin.clone()), variable("PATH", on_path.clone())]);
        let done = run_within(&standin, &["--version"], &dir, &variables, Duration::from_secs(30))
            .unwrap_or_else(|| panic!("the {tool} stand-in named in {setting} did not finish: it ran itself"));
        let said = String::from_utf8_lossy(&done.stderr).into_owned();
        let ran = took(&log).unwrap_or_default();
        assert_eq!(ran.lines().last(), Some("--version"), "{tool} on PATH did not run: {said}");
        assert!(said.contains(&format!("{setting} names a stand-in")), "{setting} was passed over in silence: {said}");
    }
}
