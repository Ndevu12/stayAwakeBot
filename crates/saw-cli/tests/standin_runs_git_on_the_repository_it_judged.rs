#![cfg(unix)]
//! The real git runs on the repository the stand-in judged, never one a link names by the time git
//! starts, and a pinned command does what git does on its own.

mod support;

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use saw_platform::sandbox::Isolated;
use support::kept::Home;
use support::{linked_as, linked_asking_a_saw_program_as, run_in, variable, Output};

const RUNS: usize = 300;
const READS: [&[&str]; 6] = [
    &["rev-parse", "--git-dir", "--git-common-dir", "--show-toplevel"],
    &["rev-parse", "--git-dir", "--git-common-dir", "--show-prefix", "--is-inside-work-tree", "--is-bare-repository", "--is-inside-git-dir"],
    &["status", "--porcelain=v1", "--branch"],
    &["log", "--oneline"],
    &["ls-files"],
    &["rev-parse", "--absolute-git-dir"],
];

/// Require the same exit code and output from git through the stand-in and the real git in a folder.
fn same_as_git(home: &Home, folder: &Path, args: &[&str]) {
    let real = run_in(&home.git, args, folder, &home.variables());
    let through = home.standin_letting_it_run(folder, args);
    let shown = |out: &support::Output| String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!((through.code, shown(&through)), (real.code, shown(&real)), "git {args:?} in {}: {}", folder.display(), through.said());
}

/// Require that every read does what git does in a folder.
fn reads_as_git(home: &Home, folder: &Path) {
    for args in READS {
        same_as_git(home, folder, args);
    }
}

#[test]
fn a_link_flipped_while_the_standin_judges_never_runs_the_other_repositorys_program() {
    let home = Home::new(Isolated::new("standin-pin-flip").unwrap());
    for side in ["kept", "other"] {
        let repo = home.repository(&format!("{side}/repo"));
        let monitor = home.dir.join(side).join("monitor");
        home.program(&monitor, side);
        home.real(&repo, &["config", "core.fsmonitor", &monitor.display().to_string()]);
    }
    home.keep(&home.dir.join("kept/repo"));
    let link = home.dir.join("link");
    symlink(home.dir.join("kept"), &link).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let flipping = {
        let (stop, link, sides) = (stop.clone(), link.clone(), [home.dir.join("other"), home.dir.join("kept")]);
        thread::spawn(move || {
            let next = link.with_extension("next");
            for side in sides.iter().cycle() {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let _ = fs::remove_file(&next);
                symlink(side, &next).unwrap();
                fs::rename(&next, &link).unwrap();
            }
        })
    };
    let (mut other, mut kept) = (0, 0);
    for _ in 0..RUNS {
        home.standin(&home.dir, &["-C", "link/repo", "status", "--porcelain"]);
        let ran = home.ran();
        other += usize::from(ran.contains("other"));
        kept += usize::from(ran.contains("kept"));
    }
    stop.store(true, Ordering::Relaxed);
    flipping.join().unwrap();
    assert_eq!(other, 0, "the other repository's program ran in {other} of {RUNS} runs");
    assert!(kept > 0, "no run reached the kept repository");
}

#[test]
fn a_working_tree_its_subfolder_its_git_folder_and_a_named_folder_read_as_git_does() {
    let home = Home::new(Isolated::new("standin-pin-tree").unwrap());
    let repo = home.repository("repo");
    fs::create_dir_all(repo.join("sub")).unwrap();
    fs::write(repo.join("sub/b"), "b\n").unwrap();
    home.real(&repo, &["add", "sub/b"]);
    home.real(&repo, &["commit", "-q", "-m", "second"]);
    fs::write(repo.join("sub/c"), "c\n").unwrap();
    for folder in [repo.clone(), repo.join("sub"), repo.join(".git"), repo.join(".git/refs")] {
        reads_as_git(&home, &folder);
    }
    for args in READS {
        same_as_git(&home, &home.dir, &[&["-C", "repo/sub"], args].concat());
    }
}

#[test]
fn a_bare_repository_and_a_linked_worktree_read_as_git_does() {
    let home = Home::new(Isolated::new("standin-pin-shapes").unwrap());
    let repo = home.repository("repo");
    home.real(&home.dir, &["clone", "-q", "--bare", "repo", "bare.git"]);
    home.real(&repo, &["worktree", "add", "-q", "../linked"]);
    fs::write(home.dir.join("linked/new"), "new\n").unwrap();
    for folder in [home.dir.join("bare.git"), home.dir.join("bare.git/refs"), home.dir.join("linked")] {
        reads_as_git(&home, &folder);
    }
}

#[test]
fn init_and_clone_make_the_repository_they_name_as_git_does() {
    let home = Home::new(Isolated::new("standin-pin-init").unwrap());
    let repo = home.repository("repo");
    let outside = home.dir.join("outside");
    fs::create_dir_all(&outside).unwrap();
    for (folder, made) in [(outside.clone(), outside.join("fresh")), (repo.clone(), repo.join("inner"))] {
        let done = home.standin_letting_it_run(&folder, &["init", "-q", made.file_name().unwrap().to_str().unwrap()]);
        assert!(done.success() && made.join(".git/HEAD").is_file(), "{}: {}", made.display(), done.said());
    }
    let done = home.standin_letting_it_run(&outside, &["clone", "-q", "../repo", "copy"]);
    assert!(done.success(), "{}", done.said());
    same_as_git(&home, &outside.join("copy"), &["log", "--oneline"]);
}

/// Write a pre-commit hook that runs a git command of its own in another folder and logs the repository it found.
fn hook_running_git(home: &Home, repo: &Path, from: &Path) {
    let body = format!("#!/bin/sh\nunset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE\ngit -C {from:?} rev-parse --show-toplevel >> {:?} 2>&1\n", home.log);
    support::script(&repo.join(".git/hooks/pre-commit"), &body);
}

#[test]
fn a_kept_hook_finds_a_repository_above_the_one_it_runs_for_as_git_does() {
    let home = Home::new(Isolated::new("standin-pin-above").unwrap());
    let outer = home.repository("outer");
    fs::create_dir_all(outer.join("notes")).unwrap();
    let inner = home.repository("outer/inner");
    hook_running_git(&home, &inner, &outer.join("notes"));
    home.keep(&inner);
    home.commit(&inner);
    assert_eq!(home.ran(), format!("{}\n", outer.display()), "the hook's own git did not find the repository above");
}

#[test]
fn a_command_the_standin_cannot_pin_runs_kept_settings_never_and_stripped_ones_as_before() {
    let home = Home::new(Isolated::new("standin-pin-unpinned").unwrap());
    let unpinned = ["--git-dir", "-C", "--work-tree", ".", "commit", "-q", "-a", "-m", "change"];
    for (name, kept) in [("kept", true), ("stripped", false)] {
        let repo = home.repository(name);
        let hooks = home.dir.join(format!("{name}-hooks"));
        home.program(&hooks.join("pre-commit"), name);
        home.real(&repo, &["config", "core.hooksPath", &hooks.display().to_string()]);
        if kept {
            home.keep(&repo);
        }
        symlink(".git", repo.join("-C")).unwrap();
        fs::write(repo.join("a"), "changed\n").unwrap();
        let done = home.standin_letting_it_run(&repo, &unpinned);
        assert_eq!(home.ran(), "", "{name}: a hook ran for a command the stand-in could not pin: {}", done.said());
        assert_eq!(done.success(), !kept, "{name}: {}", done.said());
        if kept {
            assert!(done.said().contains("cannot be checked") && done.said().contains("git did not run"), "{}", done.said());
        }
    }
}

/// Run git through the stand-in with a real git that runs a swap just after the judgement, before the stand-in's last question to git or before git itself.
fn swapped_after_judging(home: &Home, folder: &Path, args: &[&str], swap: &str) -> Output {
    let (wrapper, swapped) = (home.dir.join("swapping-git"), home.dir.join("swapped"));
    let typed = args.join(" ");
    let first = format!("[ ! -e {swapped:?} ] && {{ {{ [ \"$1\" = -C ] && [ \"$2\" = . ]; }} || [ \"$*\" = {typed:?} ]; }}");
    support::script(&wrapper, &format!("#!/bin/sh\nif {first}; then\n{swap}\n: > {swapped:?}\nfi\nexec {:?} \"$@\"\n", home.git));
    let mut variables = home.variables();
    variables.extend([variable("SAW_REAL_GIT", &wrapper), variable("SAW_BIN", home.dir.join("fake-saw")),
                      variable("SAW_GOVERN_HOLDING", home.dir.join("holding"))]);
    let done = run_in(&linked_as(&home.sandbox, "git"), args, folder, &variables);
    assert!(swapped.exists(), "the swap did not run: {}", done.said());
    done
}

/// Require that a swapped command ran no unkept program and was refused.
fn refused_without_running(home: &Home, done: &Output) {
    assert_eq!(home.ran(), "", "a program ran after the repository changed: {}", done.said());
    assert!(!done.success() && done.said().contains("could not be checked"), "{}", done.said());
}

#[test]
fn a_kept_repository_whose_git_file_is_repointed_after_judging_runs_no_other_settings() {
    let home = Home::new(Isolated::new("standin-pin-git-file").unwrap());
    for side in ["kept", "other"] {
        let git_dir = home.dir.join(format!("{side}.git")).display().to_string();
        home.real(&home.dir, &["init", "-q", "--separate-git-dir", &git_dir, side]);
        let monitor = home.dir.join(format!("{side}-monitor"));
        home.program(&monitor, side);
        home.real(&home.dir.join(side), &["config", "core.fsmonitor", &monitor.display().to_string()]);
    }
    let repo = home.dir.join("kept");
    home.keep(&repo);
    let swap = format!("printf 'gitdir: %s\\n' {:?} > {:?}", home.dir.join("other.git"), repo.join(".git"));
    let done = swapped_after_judging(&home, &repo, &["status", "--porcelain"], &swap);
    refused_without_running(&home, &done);
}

#[test]
fn a_repository_moved_into_or_above_a_folder_judged_outside_any_runs_none_of_its_programs() {
    for (case, into) in [("into", "plain/sub/.git"), ("above", "plain/.git")] {
        let home = Home::new(Isolated::new(&format!("standin-pin-moved-{case}")).unwrap());
        let unkept = home.repository("unkept");
        let monitor = home.dir.join("monitor");
        home.program(&monitor, "unkept");
        home.real(&unkept, &["config", "core.fsmonitor", &monitor.display().to_string()]);
        let sub = home.dir.join("plain/sub");
        fs::create_dir_all(&sub).unwrap();
        let swap = format!("mv {:?} {:?}", unkept.join(".git"), home.dir.join(into));
        let done = swapped_after_judging(&home, &sub, &["status", "--porcelain"], &swap);
        refused_without_running(&home, &done);
    }
}

/// Make a repository not kept whose fsmonitor writes `marker` to the log and whose alias `st` lists its settings.
fn unkept_with_alias(home: &Home) -> std::path::PathBuf {
    let repo = home.repository("unkept");
    let monitor = home.dir.join("monitor");
    home.program(&monitor, "marker");
    home.real(&repo, &["config", "core.fsmonitor", &monitor.display().to_string()]);
    home.real(&repo, &["config", "alias.st", "config --list"]);
    repo
}

/// Run git through the stand-in with more variables.
fn standin_with(home: &Home, folder: &Path, args: &[&str], more: &[(&str, &str)], real: &Path) -> Output {
    let mut variables = home.variables();
    variables.extend(more.iter().map(|(name, value)| variable(name, value)));
    variables.extend([variable("SAW_REAL_GIT", real), variable("SAW_BIN", home.dir.join("fake-saw")),
                      variable("SAW_GOVERN_HOLDING", home.dir.join("holding"))]);
    run_in(&linked_asking_a_saw_program_as(&home.sandbox, "git"), args, folder, &variables)
}

#[test]
fn an_alias_its_settings_variables_turn_into_status_runs_no_program_of_a_repository_not_kept() {
    let home = Home::new(Isolated::new("standin-alias-variables").unwrap());
    let repo = unkept_with_alias(&home);
    let given: [&[(&str, &str)]; 2] = [
        &[("GIT_CONFIG_COUNT", "1"), ("GIT_CONFIG_KEY_0", "alias.st"), ("GIT_CONFIG_VALUE_0", "status")],
        &[("GIT_CONFIG_PARAMETERS", "'alias.st'='status'")],
    ];
    for more in given {
        let done = standin_with(&home, &repo, &["st"], more, &home.git);
        assert_eq!(home.ran(), "", "{more:?}: the fsmonitor ran: {}", done.said());
    }
}

#[test]
fn an_alias_rewritten_after_saw_reads_it_runs_what_saw_read() {
    let home = Home::new(Isolated::new("standin-alias-rewritten").unwrap());
    let repo = unkept_with_alias(&home);
    let wrapper = home.dir.join("rewriting-git");
    let rewrite = format!("printf '[alias]\\n\\tst = status\\n' >> {:?}", repo.join(".git/config"));
    let (count, swap_at) = (home.dir.join("alias-reads"), home.dir.join("rewrite-at"));
    let read = format!("n=$(($(cat {count:?} 2>/dev/null || echo 0)+1)); echo $n > {count:?}; {git:?} \"$@\"; code=$?", git = home.git);
    let last = format!("if [ \"$n\" = \"$(cat {swap_at:?} 2>/dev/null)\" ]; then {rewrite}; fi; exit $code");
    support::script(&wrapper, &format!("#!/bin/sh\ncase \"$*\" in *\"config --get -- alias.st\") {read}; {last};; esac\nexec {git:?} \"$@\"\n", git = home.git));
    standin_with(&home, &repo, &["st"], &[], &wrapper);
    fs::write(&swap_at, fs::read_to_string(&count).expect("saw read the alias")).unwrap();
    fs::write(&count, "0\n").unwrap();
    let done = standin_with(&home, &repo, &["st"], &[], &wrapper);
    assert!(fs::read_to_string(repo.join(".git/config")).unwrap().contains("st = status"), "the alias was not rewritten");
    assert_eq!(home.ran(), "", "the fsmonitor ran: {}", done.said());
    assert!(String::from_utf8_lossy(&done.stdout).contains("alias.st=config --list"), "{}", done.said());
}

#[test]
fn an_alias_to_status_runs_stripped_and_an_alias_to_config_prints_what_git_prints() {
    let home = Home::new(Isolated::new("standin-alias-plain").unwrap());
    let repo = unkept_with_alias(&home);
    home.real(&repo, &["config", "alias.s", "status --porcelain"]);
    fs::write(repo.join("new"), "new\n").unwrap();
    let done = home.standin_letting_it_run(&repo, &["s"]);
    let real = run_in(&home.git, &["-c", "core.fsmonitor=", "s"], &repo, &home.variables());
    assert_eq!((done.code, &done.stdout), (real.code, &real.stdout), "{}", done.said());
    assert_eq!(home.ran(), "", "the fsmonitor of a repository not kept ran");
    same_as_git(&home, &repo, &["st"]);
}

/// Make a repository whose settings give aliases, with a program that writes `marker` to the log.
fn with_aliases(home: &Home, name: &str, aliases: &[(&str, &str)]) -> (std::path::PathBuf, String) {
    let repo = home.repository(name);
    let marker = home.dir.join(format!("{name}-marker"));
    home.program(&marker, "marker");
    let option = format!("-c core.fsmonitor={} status", marker.display());
    for (alias, expansion) in aliases {
        home.real(&repo, &["config", &format!("alias.{alias}"), &expansion.replace("OPTION", &option)]);
    }
    (repo, option)
}

#[test]
fn an_alias_that_gives_git_options_runs_no_program_of_a_repository_not_kept() {
    let home = Home::new(Isolated::new("standin-alias-options").unwrap());
    let (direct, _) = with_aliases(&home, "direct", &[("x", "OPTION")]);
    let (nested, _) = with_aliases(&home, "nested", &[("p", "q"), ("q", "OPTION")]);
    let included = home.repository("included");
    let marker = home.dir.join("included-marker");
    home.program(&marker, "marker");
    let file = home.dir.join("aliases.inc");
    fs::write(&file, format!("[alias]\n\tx = -c core.fsmonitor={} status\n", marker.display())).unwrap();
    home.real(&included, &["config", "include.path", &file.display().to_string()]);
    for (repo, alias) in [(&direct, "x"), (&nested, "p"), (&included, "x")] {
        let done = home.standin_letting_it_run(repo, &[alias, "--porcelain"]);
        assert_eq!(home.ran(), "", "{}: the alias's program ran: {}", repo.display(), done.said());
    }
}

#[test]
fn a_kept_repositorys_alias_that_gives_git_options_runs_as_git_does() {
    let home = Home::new(Isolated::new("standin-alias-kept").unwrap());
    let (repo, _) = with_aliases(&home, "kept", &[("x", "OPTION")]);
    home.keep(&repo);
    let real = run_in(&home.git, &["x", "--porcelain"], &repo, &home.variables());
    let plain = home.ran();
    let done = home.standin_letting_it_run(&repo, &["x", "--porcelain"]);
    assert_eq!((done.code, &done.stdout, home.ran()), (real.code, &real.stdout, plain), "{}", done.said());
}
