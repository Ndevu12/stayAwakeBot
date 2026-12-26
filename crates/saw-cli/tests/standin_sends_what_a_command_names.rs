#![cfg(unix)]
//! A git command that brings no files goes to saw, marked as one, when it names a setting that may
//! run something, a file to write, a hooks template, a configuration change or a fetch.

mod support;

use std::path::PathBuf;

use saw_platform::sandbox::Isolated;
use support::{folder_in, linked_asking_a_saw_program_as, real_git, run_in, sandbox_variables, script, took, variable, work_folder, Output};

/// Answers the questions the stand-in asks git about where a push or ls-remote goes the way git
/// answers them outside a repository, and leaves them out of the record of git running.
const ANSWERS_LOOKUPS: &str = r#"for last; do :; done
case "$*" in
  *"remote get-url --push --all -- "*) exit 2 ;;
  *"config --get-regexp -- ^url"*) exit 1 ;;
  *"symbolic-ref --short -q HEAD") exit 1 ;;
  *"ls-remote --get-url -- "*) echo "$last"; exit 0 ;;
esac
"#;
const ASKED: &str = r#"{"reason":"the command makes git run files from this folder","checked":true,"decision":{"choices":["run-as-typed","leave-unchanged"]}}"#;

struct Terminal {
    sandbox: Isolated,
    dir: PathBuf,
    programs: PathBuf,
    real_log: PathBuf,
    saw_log: PathBuf,
}

impl Terminal {
    fn new(sandbox: Isolated) -> Terminal {
        let dir = work_folder(&sandbox);
        let (real_log, saw_log, programs) = (dir.join("real.log"), dir.join("saw.log"), folder_in(&sandbox, "programs"));
        script(&programs.join("real-program"), &format!("#!/bin/sh\n{ANSWERS_LOOKUPS}echo \"$@\" >> {real_log:?}\n"));
        script(&programs.join("fake-saw"), &format!("#!/bin/sh\necho \"$@\" >> {saw_log:?}\nprintf '%s\\n' '{ASKED}'\nexit 2\n"));
        Terminal { sandbox, dir, programs, real_log, saw_log }
    }

    fn run(&self, args: &[&str], environment: &[(&str, &str)]) -> Output {
        let mut variables = sandbox_variables(&self.sandbox);
        variables.extend([
            variable("SAW_REAL_GIT", self.programs.join("real-program")),
            variable("SAW_BIN", self.programs.join("fake-saw")),
            variable("PATH", &self.programs),
            variable("SAW_GOVERN_HOLDING", self.dir.join("holding")),
        ]);
        variables.extend(environment.iter().map(|(name, value)| variable(name, *value)));
        run_in(&linked_asking_a_saw_program_as(&self.sandbox, "git"), args, &self.dir, &variables)
    }
}

#[test]
fn a_command_that_names_what_saw_checks_goes_to_saw_and_does_not_run() {
    let terminal = Terminal::new(Isolated::new("standin-names-named").unwrap());
    let named: &[(&[&str], &[(&str, &str)])] = &[
        (&["-c", "core.hooksPath=.githooks", "commit", "-m", "x"], &[]),
        (&["-c", "core.fsmonitor=./watch.sh", "status"], &[]),
        (&["commit", "-m", "x"], &[("GIT_CONFIG_PARAMETERS", "'core.hooksPath'='.githooks'")]),
        (&["commit", "-m", "x"], &[("GIT_CONFIG_COUNT", "1")]),
        (&["diff", "--output=loader.js", "HEAD", "origin/evil"], &[]),
        (&["log", "--output", "run.sh", "-1"], &[]),
        (&["init", "--template=hooks-template"], &[]),
        (&["init", "--templ", "hooks-template"], &[]),
        (&["init"], &[("GIT_TEMPLATE_DIR", "hooks-template")]),
        (&["config", "core.hooksPath", ".githooks"], &[]),
        (&["config", "set", "core.hooksPath", ".githooks"], &[]),
        (&["config", "--add", "include.path", "shared.cfg"], &[]),
        (&["config", "--edit"], &[]),
        (&["remote", "add", "-f", "other", "https://example.invalid/r"], &[]),
        (&["remote", "update"], &[]),
        (&["push", ".", "HEAD:refs/heads/x"], &[]),
        (&["push", "../other", "main"], &[]),
        (&["push", "file:///srv/other", "main"], &[]),
        (&["push", "--receive-pack=git receive-pack", "https://example.invalid/r"], &[]),
        (&["push", "--rec", "x", "https://example.invalid/r"], &[]),
        (&["maintenance", "run", "--task=prefetch"], &[]),
        (&["maintenance", "start"], &[]),
        (&["init", "new-project"], &[]),
        (&["config", "--unset-a", "core.hooksPath"], &[]),
        (&["config", "--remove-sec", "core"], &[]),
        (&["config", "--rep", "core.hooksPath", ".githooks"], &[]),
        (&["config", "--ad", "core.hooksPath", ".githooks"], &[]),
        (&["config", "--ed"], &[]),
        (&["config", "--get", "--unset", "x"], &[]),
        (&["status"], &[("GIT_CONFIG_GLOBAL", "tools/dev.gitconfig")]),
        (&["status"], &[("GIT_CONFIG_SYSTEM", "/etc/other")]),
        (&["status"], &[("GIT_CONFIG", "x.cfg")]),
        (&["status"], &[("GIT_CONFIG_NOSYSTEM", "1")]),
    ];
    for (args, environment) in named {
        let out = terminal.run(args, environment);
        let asked = took(&terminal.saw_log).unwrap_or_default();
        assert!(asked.contains("--brings-no-files"), "{args:?} {environment:?}: saw was not told: {asked:?}");
        assert!(took(&terminal.real_log).is_none(), "{args:?}: git ran before saw answered");
        assert_ne!(out.code, Some(0), "{args:?}");
    }
}

#[test]
fn a_command_that_names_nothing_saw_checks_runs_as_typed() {
    let terminal = Terminal::new(Isolated::new("standin-names-plain").unwrap());
    let plain: &[&[&str]] = &[
        &["status"],
        &["-c", "user.name=Me", "-c", "user.email=me@example.invalid", "commit", "-m", "x"],
        &["-c", "color.ui=always", "log"],
        &["-c", "advice.detachedHead=false", "status"],
        &["diff", "HEAD"],
        &["push", "https://example.invalid/r", "main"],
        &["push", "git@example.invalid:team/r", "main"],
        &["config", "--get", "core.hooksPath"],
        &["config", "user.name"],
        &["config", "get", "user.name"],
        &["remote", "add", "origin", "https://example.invalid/r"],
        &["remote", "-v"],
    ];
    for args in plain {
        terminal.run(args, &[]);
        assert!(took(&terminal.saw_log).is_none(), "{args:?}: saw was asked");
        let ran = took(&terminal.real_log).unwrap_or_default();
        assert_eq!(ran.lines().last(), Some(args.join(" ").as_str()), "{args:?}: git did not run as typed: {ran}");
    }
}

#[test]
fn a_push_or_ls_remote_naming_a_program_by_a_leading_part_goes_to_saw_whatever_its_target() {
    let terminal = Terminal::new(Isolated::new("standin-names-leading-part").unwrap());
    let absent = format!("{}/nodir:y", terminal.dir.display());
    let sent: &[&[&str]] = &[
        &["push", "--e=touch x", "./dst:x"],
        &["push", "--e=touch x", &absent],
        &["ls-remote", "--upload-pack=touch x", "../src"],
        &["ls-remote", "--exec=touch x", "../src"],
        &["ls-remote", "--u=touch x", "../src"],
    ];
    for args in sent {
        terminal.run(args, &[]);
        assert!(took(&terminal.saw_log).is_some_and(|asked| asked.contains("--brings-no-files")), "{args:?}");
        assert!(took(&terminal.real_log).is_none(), "{args:?}: git ran before saw answered");
    }
}

#[test]
fn a_shortened_repository_a_shortened_fetch_or_a_named_socket_goes_to_saw() {
    let terminal = Terminal::new(Isolated::new("standin-names-shortened").unwrap());
    let bare = terminal.dir.join("bare.git");
    std::fs::create_dir_all(&bare).unwrap();
    let bare = bare.to_string_lossy().into_owned();
    let (shortened, socket) = (format!("--rep={bare}"), format!("--socket={bare}/s"));
    let sent: &[&[&str]] = &[
        &["push", &shortened, "--all"],
        &["push", "--repo", &bare, "--all"],
        &["remote", "add", "--fe", "x", &bare],
        &["remote", "add", "-ft", "main", "y", &bare],
        &["credential-cache", &socket, "get"],
    ];
    for args in sent {
        terminal.run(args, &[]);
        assert!(took(&terminal.saw_log).is_some_and(|asked| asked.contains("--brings-no-files")), "{args:?}");
        assert!(took(&terminal.real_log).is_none(), "{args:?}: git ran before saw answered");
    }
}

#[test]
fn an_option_git_does_not_take_goes_to_saw_and_one_starting_a_program_the_operator_set_runs() {
    let terminal = Terminal::new(Isolated::new("standin-names-unread").unwrap());
    for args in [&["status", "--bogus"][..], &["log", "--bogus"], &["status", "-Z"], &["grep", "--o", "x"]] {
        terminal.run(args, &[]);
        assert!(took(&terminal.saw_log).is_some_and(|asked| asked.contains("--brings-no-files")), "{args:?}");
        assert!(took(&terminal.real_log).is_none(), "{args:?}: git ran before saw answered");
    }
    for args in [&["commit", "-S", "-m", "x"][..], &["log", "--show-signature"], &["diff", "--ext-diff"], &["status"], &["log"], &["diff"]] {
        terminal.run(args, &[]);
        assert!(took(&terminal.saw_log).is_none(), "{args:?}: saw was asked");
        assert!(took(&terminal.real_log).is_some(), "{args:?}: git did not run");
    }
}

#[test]
fn a_path_named_like_an_option_after_the_separator_is_asked() {
    let terminal = Terminal::new(Isolated::new("standin-names-separator").unwrap());
    let out = terminal.run(&["log", "-1", "--", "--output=x"], &[]);
    let asked = took(&terminal.saw_log).unwrap_or_default();
    assert!(asked.contains("--brings-no-files"), "saw was not told: {asked:?}");
    assert!(took(&terminal.real_log).is_none(), "git ran before saw answered");
    assert_ne!(out.code, Some(0));
}

#[test]
fn a_command_the_stand_in_does_not_read_as_bringing_no_files_is_not_marked() {
    let terminal = Terminal::new(Isolated::new("standin-names-unmarked").unwrap());
    terminal.run(&["reset", "--hard", "origin/evil"], &[]);
    let asked = took(&terminal.saw_log).unwrap_or_default();
    assert!(asked.contains("prepare") && !asked.contains("--brings-no-files"), "{asked:?}");
}

#[test]
fn a_check_that_needed_no_scan_is_said_to_be_checked() {
    let terminal = Terminal::new(Isolated::new("standin-names-wording").unwrap());
    let out = terminal.run(&["config", "core.hooksPath", ".githooks"], &[]);
    assert!(out.said().contains("saw: checked this update"), "{}", out.said());
}

#[test]
fn a_replayed_command_is_written_by_saw_and_never_run_again_with_its_words_handed_back() {
    let terminal = Terminal::new(Isolated::new("standin-names-relayed").unwrap());
    let answer = r#"{"scan":{"results":[{"verdict":"clean"}],"any_error":false},"output":{"stdout":"listed\n","stderr":"Switched to a new branch try\n"}}"#;
    script(&terminal.programs.join("fake-saw"), &format!("#!/bin/sh\necho \"$@\" >> {:?}\n[ \"$2\" = prepare ] && printf '%s\\n' '{answer}'\nexit 0\n", terminal.saw_log));
    let out = terminal.run(&["checkout", "-b", "try"], &[]);
    assert_eq!(out.code, Some(0));
    let asked = took(&terminal.saw_log).unwrap_or_default();
    assert!(asked.contains("govern prepare") && asked.contains("govern apply"), "{asked:?}");
    assert!(took(&terminal.real_log).is_none(), "git ran after saw wrote the result");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "listed\n");
    assert!(out.said().contains("Switched to a new branch try"));
}

#[test]
fn another_working_tree_sends_a_command_that_brings_nothing_to_saw() {
    let terminal = Terminal::new(Isolated::new("standin-names-worktree").unwrap());
    for (args, environment) in [
        (&["--work-tree=../other", "add", "loader.js"][..], &[][..]),
        (&["--work-tree", "../other", "status"][..], &[][..]),
        (&["status"][..], &[("GIT_WORK_TREE", "../other")][..]),
    ] {
        terminal.run(args, environment);
        let asked = took(&terminal.saw_log).unwrap_or_default();
        assert!(asked.contains("prepare") && !asked.contains("--brings-no-files"), "{args:?}: {asked:?}");
        assert!(took(&terminal.real_log).is_none(), "{args:?}: git ran before saw answered");
    }
}

/// Read the long options `git config` lists in its own usage.
fn config_options_git_lists(sandbox: &Isolated) -> Vec<String> {
    let out = run_in(&real_git(sandbox), &["config", "--get", "-h"], sandbox.root(), &sandbox_variables(sandbox));
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), out.said());
    text.lines()
        .flat_map(|line| line.split_whitespace().take(3).collect::<Vec<_>>())
        .filter(|word| word.starts_with("--"))
        .map(|word| word.trim_end_matches(',').replace("--[no-]", "--"))
        .collect()
}

#[test]
fn every_config_option_git_lists_is_read_as_git_reads_it_however_it_is_abbreviated() {
    const WRITES: &[&str] = &["--replace-all", "--add", "--unset", "--unset-all", "--rename-section", "--remove-section", "--edit"];
    const READS: &[&str] = &["--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "--get-color", "--get-colorbool"];
    const OTHERS: &[&str] = &["--global", "--system", "--local", "--worktree", "--file", "--blob", "--null", "--name-only",
        "--show-origin", "--show-scope", "--show-names", "--type", "--bool", "--int", "--bool-or-int", "--bool-or-str", "--path",
        "--expiry-date", "--default", "--comment", "--fixed-value", "--includes"];
    let terminal = Terminal::new(Isolated::new("standin-names-config-options").unwrap());
    let listed = config_options_git_lists(&terminal.sandbox);
    assert!(listed.len() > 20, "git config listed too few options: {listed:?}");
    for option in &listed {
        assert!(WRITES.contains(&option.as_str()) || READS.contains(&option.as_str()) || OTHERS.contains(&option.as_str()),
                "git config lists {option}, which this test does not place");
    }
    for write in WRITES {
        for end in 4..=write.len() {
            let spelled = &write[..end];
            if listed.iter().filter(|option| option.starts_with(spelled)).count() != 1 {
                continue;
            }
            terminal.run(&["config", spelled, "core.hooksPath", ".githooks"], &[]);
            assert!(took(&terminal.saw_log).is_some(), "{spelled} was not sent to saw");
            let _ = took(&terminal.real_log);
        }
    }
    for read in READS {
        terminal.run(&["config", read, "core.hooksPath"], &[]);
        assert!(took(&terminal.saw_log).is_none(), "{read} was sent to saw");
        assert!(took(&terminal.real_log).is_some(), "{read}: git did not run");
    }
}
