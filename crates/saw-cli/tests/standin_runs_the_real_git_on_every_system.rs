//! The stand-in runs the real git in its place with git's output and exit code unchanged, never itself
//! under another name first on PATH and never a program in the folder it runs in.

#[path = "support/running.rs"]
mod running;

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use saw_platform::programs::placed_link::place_link;
use saw_platform::sandbox::Isolated;

use running::{folder_in, linked_as, program_file, real_git, run_in, run_within, sandbox_variables, variable, work_folder, Output, STANDIN};

fn as_git(sandbox: &Isolated, program: &Path, here: &Path, path: OsString, args: &[&str]) -> Output {
    let mut variables = sandbox_variables(sandbox);
    variables.extend([variable("PATH", path), variable("GIT_CEILING_DIRECTORIES", here.parent().unwrap())]);
    run_in(program, args, here, &variables)
}

/// Put a program that leaves a mark under git's name in a folder.
#[cfg(unix)]
fn plant_git(folder: &Path, mark: &Path) {
    let planted = folder.join("git");
    saw_platform::sandbox::plant_program(&planted, format!("#!/bin/sh\necho planted >> {mark:?}\n"), 0o755).unwrap();
}

/// Put a program that answers nothing git does under git's name in a folder.
#[cfg(windows)]
fn plant_git(folder: &Path, _mark: &Path) {
    std::fs::copy(std::env::current_exe().unwrap(), folder.join("git.exe")).unwrap();
}

#[test]
fn git_output_and_exit_code_come_back_unchanged() {
    let sandbox = Isolated::new("standin-real-git-unchanged").unwrap();
    let (git, here) = (real_git(&sandbox), work_folder(&sandbox));
    let path = OsString::from(git.parent().unwrap());
    for (args, succeeds) in [(&["--version"][..], true), (&["rev-parse", "--verify", "no-such-thing"], false)] {
        let direct = as_git(&sandbox, &git, &here, path.clone(), args);
        let through = as_git(&sandbox, &linked_as(&sandbox, "git"), &here, path.clone(), args);
        assert_eq!((through.code, &through.stdout, &through.stderr), (direct.code, &direct.stdout, &direct.stderr), "{args:?}");
        assert_eq!(direct.success(), succeeds, "{args:?}: {}", direct.said());
    }
}

#[test]
fn other_names_for_the_standin_first_on_path_are_passed_over() {
    let sandbox = Isolated::new("standin-real-git-other-names").unwrap();
    let (git, here) = (real_git(&sandbox), work_folder(&sandbox));
    let other = folder_in(&sandbox, "other-names");
    place_link(Path::new(STANDIN), &other.join(program_file("git"))).unwrap();
    let path = std::env::join_paths([other.as_path(), git.parent().unwrap()]).unwrap();
    let through = as_git(&sandbox, &linked_as(&sandbox, "git"), &here, path, &["--version"]);
    assert!(through.success(), "{}", through.said());
    assert_eq!(through.stdout, as_git(&sandbox, &git, &here, git.parent().unwrap().into(), &["--version"]).stdout);
}

#[test]
fn a_git_in_the_folder_it_runs_in_is_never_run() {
    let sandbox = Isolated::new("standin-real-git-folder").unwrap();
    let (git, here) = (real_git(&sandbox), work_folder(&sandbox));
    let mark = here.join("planted.log");
    plant_git(&here, &mark);
    let expected = as_git(&sandbox, &git, &here, git.parent().unwrap().into(), &["--version"]).stdout;
    for unnamed in ["", "."] {
        let path = std::env::join_paths([Path::new(unnamed), git.parent().unwrap()]).unwrap();
        let through = as_git(&sandbox, &linked_as(&sandbox, "git"), &here, path.clone(), &["--version"]);
        assert!(through.success(), "{path:?}: {}", through.said());
        assert_eq!(through.stdout, expected, "{path:?}");
        assert!(!mark.exists(), "{path:?}: the git in the folder ran");
    }
}

#[test]
fn a_second_standin_ahead_of_the_real_git_is_passed_over_and_git_finishes() {
    let sandbox = Isolated::new("standin-real-git-second-copy").unwrap();
    let (git, here) = (real_git(&sandbox), work_folder(&sandbox));
    let copy = folder_in(&sandbox, "copy").join(program_file("saw-git-standin"));
    std::fs::copy(STANDIN, &copy).unwrap();
    let second = folder_in(&sandbox, "second").join(program_file("git"));
    place_link(&copy, &second).unwrap();
    let ours = linked_as(&sandbox, "git");
    let path = std::env::join_paths([ours.parent().unwrap(), second.parent().unwrap(), git.parent().unwrap()]).unwrap();
    let mut variables = sandbox_variables(&sandbox);
    variables.push(variable("PATH", path));
    let expected = as_git(&sandbox, &git, &here, git.parent().unwrap().into(), &["--version"]).stdout;
    for program in [ours, second] {
        let through = run_within(&program, &["--version"], &here, &variables, Duration::from_secs(30));
        let through = through.unwrap_or_else(|| panic!("{}: the stand-ins ran each other instead of git", program.display()));
        assert!(through.success(), "{}", through.said());
        assert_eq!(through.stdout, expected, "{}", program.display());
    }
}

/// Put a script that runs git by name in turn under git's name in a folder.
#[cfg(unix)]
fn plant_wrapper(folder: &Path) {
    saw_platform::sandbox::plant_program(folder.join("git"), "#!/bin/sh\ngit \"$@\"\n", 0o755).unwrap();
}

/// Put a script that runs git by name in turn under git's name in a folder.
#[cfg(windows)]
fn plant_wrapper(folder: &Path) {
    std::fs::write(folder.join("git.cmd"), "@git %*\r\n").unwrap();
}

#[test]
fn a_script_named_git_that_runs_git_reaches_the_real_git() {
    let sandbox = Isolated::new("standin-real-git-wrapper").unwrap();
    let (git, here, wrapper) = (real_git(&sandbox), work_folder(&sandbox), folder_in(&sandbox, "wrapper"));
    plant_wrapper(&wrapper);
    let ours = linked_as(&sandbox, "git");
    let path = std::env::join_paths([ours.parent().unwrap(), &wrapper, git.parent().unwrap()]).unwrap();
    let mut variables = sandbox_variables(&sandbox);
    variables.push(variable("PATH", path));
    let through = run_within(&ours, &["--version"], &here, &variables, Duration::from_secs(30)).expect("the script and the stand-in ended");
    assert!(through.success() && through.stdout.starts_with(b"git version"), "{}", through.said());
}
