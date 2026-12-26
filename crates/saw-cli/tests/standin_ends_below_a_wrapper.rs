#![cfg(unix)]
//! A script of the user's own under git's name that runs git by name in turn reaches the real git
//! through the stand-in, and the check stays on below it.

mod support;

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::programs::placed_copy::{turn_on_in, turned_on_in};
use saw_platform::sandbox::{Isolated, plant_program};
use support::{linked_as, real_git, run_in, sandbox_variables, script, took, variable, work_folder, Output, STANDIN};

/// Put a script that runs a tool by name in turn in a folder of its own. It stops by itself after many runs.
fn wrapper(sandbox: &Isolated, folder: &str, tool: &str) -> PathBuf {
    let wrapper = sandbox.folder(folder).unwrap().join(tool);
    let log = sandbox.root().join("runs.log");
    script(&wrapper, &format!("#!/bin/sh\necho {folder} >> {log:?}\n[ $(/usr/bin/wc -l < {log:?}) -gt 200 ] && exit 99\n{tool} \"$@\"\n"));
    wrapper
}

/// Copy the stand-in under git's name in a folder of its own, its check turned on by the mark beside it.
fn marked(sandbox: &Isolated) -> PathBuf {
    let copy = sandbox.folder("marked").unwrap().join("git");
    plant_program(&copy, fs::read(STANDIN).unwrap(), 0o755).unwrap();
    turn_on_in(copy.parent().unwrap()).unwrap();
    copy
}

/// Run a stand-in with these folders after its own on PATH, its check on in the shell when it is no marked copy.
fn checked(sandbox: &Isolated, standin: &Path, then: &[&Path], more: &[(OsString, OsString)], args: &[&str]) -> Output {
    let path = std::env::join_paths([standin.parent().unwrap()].iter().chain(then)).unwrap();
    let mut variables = sandbox_variables(sandbox);
    variables.push(variable("PATH", path));
    variables.extend((!standin.parent().is_some_and(turned_on_in)).then(|| variable("SAW_GOVERN_SYSTEM", "1")));
    variables.extend(more.iter().cloned());
    run_in(standin, args, &work_folder(sandbox), &variables)
}

fn runs(sandbox: &Isolated) -> String {
    took(&sandbox.root().join("runs.log")).unwrap_or_default()
}

#[test]
fn each_wrapper_runs_once_and_then_the_real_git() {
    let sandbox = Isolated::new("standin-wrapper-once").unwrap();
    let (standin, git) = (linked_as(&sandbox, "git"), real_git(&sandbox));
    let (one, two) = (wrapper(&sandbox, "one", "git"), wrapper(&sandbox, "two", "git"));
    let folders = [one.parent().unwrap(), two.parent().unwrap(), git.parent().unwrap()];
    for standin in [&standin, &marked(&sandbox)] {
        let done = checked(&sandbox, standin, &folders, &[], &["--version"]);
        assert!(done.success() && done.stdout.starts_with(b"git version"), "{}", done.said());
        assert_eq!(runs(&sandbox), "one\ntwo\n");
    }
    let done = checked(&sandbox, &standin, &folders[2..], &[variable("SAW_REAL_GIT", &one)], &["--version"]);
    assert!(done.success() && done.stdout.starts_with(b"git version"), "{}", done.said());
    assert_eq!(runs(&sandbox), "one\n");
}

/// Give the lines a script starts with to count its runs, ending by itself after many.
fn counted(sandbox: &Isolated, name: &str) -> String {
    let log = sandbox.root().join("runs.log");
    format!("#!/bin/sh\necho {name} >> {log:?}\n[ $(/usr/bin/wc -l < {log:?}) -gt 200 ] && exit 99\n")
}

fn assert_reached_git(done: &Output) {
    assert!(done.success() && done.stdout.ends_with(b"\n") && done.stdout.starts_with(b"git version"), "{}", done.said());
}

#[test]
fn a_script_that_empties_its_environment_reaches_the_real_git() {
    for run in ["exec /usr/bin/env -i HOME=\"$HOME\" PATH=\"$PATH\" git \"$@\"", "/usr/bin/env -i HOME=\"$HOME\" PATH=\"$PATH\" git \"$@\"\nexit $?"] {
        let sandbox = Isolated::new("standin-wrapper-emptied").unwrap();
        let git = real_git(&sandbox);
        let one = sandbox.folder("one").unwrap().join("git");
        script(&one, &format!("{}{run}\n", counted(&sandbox, "one")));
        for _ in 0..2 {
            assert_reached_git(&checked(&sandbox, &linked_as(&sandbox, "git"), &[one.parent().unwrap(), git.parent().unwrap()], &[], &["--version"]));
            assert_eq!(runs(&sandbox), "one\n".repeat(5), "{run}");
        }
    }
}

#[test]
fn a_command_saw_reads_the_repository_for_ends_below_a_script_that_empties_its_environment() {
    let sandbox = Isolated::new("standin-wrapper-emptied-reads").unwrap();
    let git = real_git(&sandbox);
    let one = sandbox.folder("one").unwrap().join("git");
    script(&one, &format!("{}exec /usr/bin/env -i HOME=\"$HOME\" GIT_CONFIG_NOSYSTEM=1 PATH=\"$PATH\" git \"$@\"\n", counted(&sandbox, "one")));
    run_in(&git, &["init", "-q"], &work_folder(&sandbox), &sandbox_variables(&sandbox));
    let done = checked(&sandbox, &linked_as(&sandbox, "git"), &[one.parent().unwrap(), git.parent().unwrap()], &[], &["status", "--short"]);
    assert!(done.success(), "{}", done.said());
    assert!(runs(&sandbox).lines().count() < 100, "{}", runs(&sandbox));
}

#[test]
fn uninstall_removes_what_was_kept_for_the_scripts() {
    let sandbox = Isolated::new("standin-wrapper-kept").unwrap();
    let (one, git) = (wrapper(&sandbox, "one", "git"), real_git(&sandbox));
    assert_reached_git(&checked(&sandbox, &linked_as(&sandbox, "git"), &[one.parent().unwrap(), git.parent().unwrap()], &[], &["--version"]));
    let home = sandbox_variables(&sandbox).into_iter().find(|(name, _)| name == "HOME").unwrap().1;
    let kept = Path::new(&home).join(".local/state/saw/govern/handed-over");
    assert_eq!(fs::read_dir(&kept).unwrap().count(), 1);
    run_in(Path::new(STANDIN), &["uninstall"], &work_folder(&sandbox), &sandbox_variables(&sandbox));
    assert!(!kept.exists());
}

#[test]
fn a_link_in_place_of_the_folder_of_the_kept_files_leads_to_nothing_removed() {
    let sandbox = Isolated::new("standin-wrapper-kept-link").unwrap();
    let (one, git, theirs) = (wrapper(&sandbox, "one", "git"), real_git(&sandbox), sandbox.folder("theirs").unwrap());
    let home = sandbox_variables(&sandbox).into_iter().find(|(name, _)| name == "HOME").unwrap().1;
    let state = Path::new(&home).join(".local/state/saw/govern");
    fs::create_dir_all(&state).unwrap();
    std::os::unix::fs::symlink(&theirs, state.join("handed-over")).unwrap();
    for name in ["letter.txt", "12-34"] {
        fs::write(theirs.join(name), "the operator's").unwrap();
    }
    assert_reached_git(&checked(&sandbox, &linked_as(&sandbox, "git"), &[one.parent().unwrap(), git.parent().unwrap()], &[], &["--version"]));
    run_in(Path::new(STANDIN), &["uninstall"], &work_folder(&sandbox), &sandbox_variables(&sandbox));
    assert_eq!(fs::read_dir(&theirs).unwrap().count(), 2);
}

#[test]
fn a_named_script_in_a_folder_with_a_colon_runs_once() {
    let sandbox = Isolated::new("standin-wrapper-colon").unwrap();
    let git = real_git(&sandbox);
    let one = sandbox.folder("x:y").unwrap().join("git");
    script(&one, &format!("{}git \"$@\"\n", counted(&sandbox, "one")));
    assert_reached_git(&checked(&sandbox, &linked_as(&sandbox, "git"), &[git.parent().unwrap()], &[variable("SAW_REAL_GIT", &one)], &["--version"]));
    assert_eq!(runs(&sandbox), "one\n");
}

#[test]
fn a_script_that_starts_gh_before_git_reaches_the_real_git() {
    let sandbox = Isolated::new("standin-wrapper-gh-between").unwrap();
    let git = real_git(&sandbox);
    let (one, gh) = (sandbox.folder("one").unwrap().join("git"), sandbox.folder("tools").unwrap().join("gh"));
    script(&one, &format!("{}gh git --version > /dev/null\ngit \"$@\"\n", counted(&sandbox, "one")));
    std::os::unix::fs::symlink("/usr/bin/env", &gh).unwrap();
    linked_as(&sandbox, "gh");
    let named = [variable("SAW_REAL_GIT", &one), variable("SAW_REAL_GH", &gh)];
    assert_reached_git(&checked(&sandbox, &linked_as(&sandbox, "git"), &[git.parent().unwrap()], &named, &["--version"]));
    let ran = runs(&sandbox).lines().count();
    assert!((1..=10).contains(&ran), "{ran}");
}

#[test]
fn a_script_runs_for_each_command_of_a_clean_shell_it_opened() {
    let sandbox = Isolated::new("standin-wrapper-clean-shell").unwrap();
    let git = real_git(&sandbox);
    let (one, typed) = (sandbox.folder("one").unwrap().join("git"), sandbox.root().join("typed.log"));
    let clean = "[ \"$1\" = clean ] && exec /usr/bin/env -i HOME=\"$HOME\" PATH=\"$PATH\" /bin/sh -c 'git --version; git --version'\n";
    script(&one, &format!("{}echo \"$1\" >> {typed:?}\n{clean}exec git \"$@\"\n", counted(&sandbox, "one")));
    assert_reached_git(&checked(&sandbox, &linked_as(&sandbox, "git"), &[one.parent().unwrap(), git.parent().unwrap()], &[], &["clean"]));
    assert_eq!(took(&typed).unwrap().lines().filter(|word| *word == "--version").count(), 2);
}

#[test]
fn git_started_below_git_many_times_is_no_loop() {
    let sandbox = Isolated::new("standin-git-below-git").unwrap();
    let (standin, git, here) = (linked_as(&sandbox, "git"), real_git(&sandbox), work_folder(&sandbox));
    let nest = sandbox.folder("nest").unwrap().join("nest");
    script(&nest, &format!("#!/bin/sh\n[ \"$1\" -gt 0 ] && exec {standin:?} nest $(($1-1))\n{standin:?} --version\n"));
    assert!(run_in(&git, &["config", "--global", "alias.nest", &format!("!{}", nest.display())], &here, &sandbox_variables(&sandbox)).success());
    let as_typed = [variable("SAW_GOVERN_DECISION", "run-as-typed")];
    assert_reached_git(&checked(&sandbox, &standin, &[git.parent().unwrap()], &as_typed, &["nest", "12"]));
}

/// Put the built program that runs git by name under git's name in a folder of its own.
fn built_wrapper(sandbox: &Isolated) -> PathBuf {
    let built = Path::new(STANDIN).with_file_name("examples").join("runs_git_by_name");
    let copy = sandbox.folder("built").unwrap().join("git");
    plant_program(&copy, fs::read(&built).unwrap_or_else(|_| panic!("{} is not built: `cargo test -p saw-cli` builds it", built.display())), 0o755).unwrap();
    copy
}

#[test]
fn a_built_program_named_git_that_runs_git_gives_way_to_the_real_git() {
    let sandbox = Isolated::new("standin-wrapper-built").unwrap();
    let (built, git) = (built_wrapper(&sandbox), real_git(&sandbox));
    let one = wrapper(&sandbox, "one", "git");
    for folders in [vec![&built, &git], vec![&one, &built, &git]] {
        let folders: Vec<&Path> = folders.into_iter().map(|program| program.parent().unwrap()).collect();
        assert_reached_git(&checked(&sandbox, &linked_as(&sandbox, "git"), &folders, &[], &["--version"]));
        let ran = runs(&sandbox);
        assert!(ran.contains("built") && ran.lines().count() <= 100, "{ran}");
    }
}

#[test]
fn a_program_that_came_back_is_named_when_there_is_no_other_git() {
    let sandbox = Isolated::new("standin-wrapper-named").unwrap();
    let built = built_wrapper(&sandbox);
    let done = checked(&sandbox, &linked_as(&sandbox, "git"), &[built.parent().unwrap()], &[], &["--version"]);
    let said = format!("saw: could not find the real git: {} ran git again, and no other git is on PATH", built.display());
    assert!(!done.success() && done.said().contains(&said), "{}", done.said());
}

#[test]
fn a_wrapper_with_no_git_behind_it_ends_with_the_reason() {
    let sandbox = Isolated::new("standin-wrapper-alone").unwrap();
    let one = wrapper(&sandbox, "one", "git");
    let shell = sandbox.folder("shell").unwrap();
    for tool in ["sh"] {
        std::os::unix::fs::symlink(Path::new("/bin").join(tool), shell.join(tool)).unwrap();
    }
    let done = checked(&sandbox, &linked_as(&sandbox, "git"), &[one.parent().unwrap(), &shell], &[], &["--version"]);
    assert!(!done.success() && done.said().contains("could not find the real git"), "{}", done.said());
    assert_eq!(runs(&sandbox), "one\n");
}

#[test]
fn a_gh_wrapper_reaches_the_real_gh() {
    let sandbox = Isolated::new("standin-wrapper-gh").unwrap();
    let (one, git) = (wrapper(&sandbox, "one", "gh"), real_git(&sandbox));
    let tools = sandbox.folder("tools").unwrap();
    script(&tools.join("gh"), "#!/bin/sh\necho the real gh\n");
    let done = checked(&sandbox, &linked_as(&sandbox, "gh"), &[one.parent().unwrap(), &tools, git.parent().unwrap()], &[], &["--version"]);
    assert_eq!(done.stdout, b"the real gh\n", "{}", done.said());
    assert_eq!(runs(&sandbox), "one\n");
}

#[test]
fn an_update_below_a_wrapper_and_one_in_the_users_own_hook_are_checked() {
    let sandbox = Isolated::new("standin-wrapper-checked").unwrap();
    let (standin, one, git, here) = (linked_as(&sandbox, "git"), wrapper(&sandbox, "one", "git"), real_git(&sandbox), work_folder(&sandbox));
    let folders = [one.parent().unwrap(), git.parent().unwrap()];
    for standin in [&standin, &marked(&sandbox)] {
        let said = checked(&sandbox, standin, &folders, &[], &["clone", "/nothing-is-here", "arrived"]).said();
        assert!(said.contains("git did not run"), "{said}");
        runs(&sandbox);
    }
    assert!(run_in(&git, &["init", "-q"], &here, &sandbox_variables(&sandbox)).success());
    let log = sandbox.root().join("hook.log");
    let hooks = sandbox.folder("hooks").unwrap();
    assert!(run_in(&git, &["config", "--global", "core.hooksPath", hooks.to_str().unwrap()], &here, &sandbox_variables(&sandbox)).success());
    script(&hooks.join("post-commit"), &format!("#!/bin/sh\n({standin:?} --version; {standin:?} clone /nothing-is-here arrived) >> {log:?} 2>&1\n"));
    let who = ["GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"].map(|name| variable(name, "t@t"));
    let hook_with = |then: &[&Path]| {
        runs(&sandbox);
        let done = checked(&sandbox, &standin, then, &who, &["commit", "-q", "--allow-empty", "-m", "one"]);
        took(&log).unwrap_or_else(|| panic!("the hook did not run: {}", done.said()))
    };
    let (with_a_wrapper, without) = (hook_with(&folders), hook_with(&folders[1..]));
    assert!(without.contains("git version") && without.contains("git did not run"), "{without}");
    assert_eq!(with_a_wrapper, without);
}

#[test]
fn what_saw_runs_itself_to_check_an_update_ends_below_a_wrapper() {
    let sandbox = Isolated::new("standin-wrapper-saws-own").unwrap();
    let (one, git, here) = (wrapper(&sandbox, "one", "git"), real_git(&sandbox), work_folder(&sandbox));
    let folders = [one.parent().unwrap(), git.parent().unwrap()];
    let who = ["GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"].map(|name| variable(name, "t@t"));
    let variables = [sandbox_variables(&sandbox), who.to_vec()].concat();
    for args in [&["init", "-q", "-b", "main"][..], &["commit", "-q", "--allow-empty", "-m", "one"], &["branch", "update"], &["remote", "add", "origin", "."]] {
        assert!(run_in(&git, args, &here, &variables).success());
    }
    for standin in [linked_as(&sandbox, "git"), marked(&sandbox)] {
        let said = |then: &[&Path]| checked(&sandbox, &standin, then, &who, &["pull", "origin", "update"]).said();
        let without = said(&folders[1..]);
        assert!(without.contains("git did not run"), "{without}");
        assert_eq!(said(&folders), without, "{}", standin.display());
        assert!(!runs(&sandbox).is_empty(), "saw's own reads go through the wrapper");
    }
}
