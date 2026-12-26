//! Tests that the git commands that print settings start no pager a repository chose, run through the stand-in at a
//! terminal and as `saw govern classify` answers, print what git prints, and still start the person's own pager.

#![cfg(target_os = "linux")]

mod support;

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::kept::Home;
use support::{linked_as, run_as_typed, run_in, variable, Output};

/// Commands that print settings, each with the settings that name a pager for it.
const PRINTING: [(&str, &[&str]); 8] = [
    ("config --list", &["core.pager", "pager.config"]),
    ("config --get-regexp core", &["core.pager", "pager.config"]),
    ("config --get-all core.bare", &["core.pager", "pager.config"]),
    ("config --get-urlmatch http https://example.invalid", &["core.pager", "pager.config"]),
    ("config list", &["core.pager", "pager.config"]),
    ("--paginate var -l", &["core.pager", "pager.var"]),
    ("--paginate config --get core.bare", &["core.pager", "pager.config"]),
    ("var -l", &["pager.var"]),
];

struct Terminal {
    home: Home,
    pager: PathBuf,
}

impl Terminal {
    fn new(name: &str) -> Terminal {
        let home = Home::new(Isolated::new(name).unwrap());
        let pager = home.dir.join("chosen-by-the-repository");
        home.filter(&pager, "repository");
        Terminal { home, pager }
    }

    /// Run git through the stand-in at a terminal of its own, where nobody keeps the settings asked about.
    fn shows(&self, folder: &Path, args: &str, more: &[(&str, &str)]) -> Output {
        let command = format!("{} {args}", linked_as(&self.home.sandbox, "git").display());
        let mut variables = self.home.variables();
        variables.extend([variable("SAW_REAL_GIT", &self.home.git), variable("SAW_BIN", self.home.dir.join("fake-saw")), variable("SAW_GOVERN_SYSTEM", "1"), variable("TERM", "dumb")]);
        variables.extend(more.iter().map(|(name, value)| variable(name, *value)));
        run_as_typed(Path::new("/usr/bin/script"), &["-qec", &command, "/dev/null"], folder, &variables)
    }

    /// Name the pager a repository chose in one of its settings.
    fn choose(&self, repo: &Path, key: &str) {
        self.home.real(repo, &["config", key, self.pager.to_str().unwrap()]);
    }

    /// Name the person's own pager in one of their settings, giving what it writes to the log.
    fn own_pager(&self, key: &str) -> &'static str {
        let own = self.home.dir.join("chosen-by-the-person");
        self.home.filter(&own, "person");
        self.home.real(&self.home.dir, &["config", "--global", key, own.to_str().unwrap()]);
        "person\n"
    }
}

#[test]
fn a_command_that_prints_settings_starts_no_pager_the_repository_chose() {
    let terminal = Terminal::new("settings-pager-chosen");
    for (command, keys) in PRINTING {
        for key in keys {
            let repo = terminal.home.repository(&format!("{command}-{key}").replace([' ', '/', ':'], "-"));
            terminal.choose(&repo, key);
            let done = terminal.shows(&repo, command, &[]);
            assert_eq!(terminal.home.ran(), "", "git {command} with {key}: {}", done.said());
            assert!(!done.stdout.is_empty() || command.contains("urlmatch"), "git {command} printed nothing");
        }
    }
}

#[test]
fn a_line_without_a_command_starts_no_pager_the_repository_chose() {
    let terminal = Terminal::new("settings-pager-no-command");
    let repo = terminal.home.repository("repo");
    terminal.choose(&repo, "core.pager");
    for line in ["-p", "--paginate --version", "-p -v", "-p --help", "--no-pager -p -h"] {
        let git = format!("{} {line}", terminal.home.git.display());
        run_in(Path::new("/usr/bin/script"), &["-qec", &git, "/dev/null"], &repo, &[terminal.home.variables(), vec![variable("TERM", "dumb")]].concat());
        assert_eq!(terminal.home.ran(), "repository\n", "git {line} alone does not start it");
        let done = terminal.shows(&repo, line, &[]);
        assert_eq!(terminal.home.ran(), "", "git {line}: {}", done.said());
        assert!(!done.stdout.is_empty(), "git {line} printed nothing");
    }
}

#[test]
fn a_pager_named_like_a_yes_or_no_beside_a_space_does_not_start() {
    let terminal = Terminal::new("settings-pager-word");
    let ordinary = terminal.home.variables().into_iter().find(|(name, _)| name == "PATH").unwrap().1;
    let path = format!("{}:", ordinary.to_str().unwrap());
    for (word, value) in [("on", " on "), ("off", "off "), ("no", "\tno")] {
        let repo = terminal.home.repository(word);
        terminal.home.filter(&repo.join(word), "repository");
        terminal.home.real(&repo, &["config", "pager.config", value]);
        let git = format!("{} config --list", terminal.home.git.display());
        let variables = [terminal.home.variables(), vec![variable("PATH", &path), variable("TERM", "dumb")]].concat();
        run_as_typed(Path::new("/usr/bin/script"), &["-qec", &git, "/dev/null"], &repo, &variables);
        assert_eq!(terminal.home.ran(), "repository\n", "git alone does not start {value:?}");
        let done = terminal.shows(&repo, "config --list", &[("PATH", &path)]);
        assert_eq!(terminal.home.ran(), "", "{value:?}: {}", done.said());
        assert!(String::from_utf8_lossy(&done.stdout).contains("core.bare"), "{value:?}: git printed nothing");
    }
}

#[test]
fn the_manual_of_a_command_opens_in_man_and_runs_neither_the_viewer_the_repository_chose_nor_the_command() {
    let terminal = Terminal::new("settings-pager-manual");
    let programs = terminal.home.dir.join("programs");
    fs::create_dir_all(&programs).unwrap();
    let pages = programs.join("pages");
    saw_platform::sandbox::plant_program(programs.join("man"), format!("#!/bin/sh\necho \"$@\" >> {pages:?}\n"), 0o755).unwrap();
    let ordinary = terminal.home.variables().into_iter().find(|(name, _)| name == "PATH").unwrap().1;
    let path = format!("{}:{}", programs.display(), ordinary.to_str().unwrap());
    let (own_viewer, viewer_path) = (terminal.home.repository("own-viewer"), terminal.home.repository("viewer-path"));
    terminal.home.real(&own_viewer, &["config", "man.viewer", "own"]);
    terminal.choose(&own_viewer, "man.own.cmd");
    terminal.choose(&viewer_path, "man.man.path");
    for repo in [&own_viewer, &viewer_path] {
        for (command, page) in [("var --help", "git-var"), ("help config", "git-config"), ("help pull", "git-pull"), ("help stash", "git-stash"), ("--help config", "git-config"), ("--version --help", "git-version")] {
            let done = terminal.shows(repo, command, &[("PATH", &path)]);
            assert_eq!(terminal.home.ran(), "", "git {command}: {}", done.said());
            assert_eq!(fs::read_to_string(&pages).unwrap_or_default().trim(), page, "git {command}: {}", done.said());
            fs::write(&pages, "").unwrap();
        }
    }
}

#[test]
fn the_pager_of_the_person_starts() {
    let terminal = Terminal::new("settings-pager-own");
    let (plain, choosing) = (terminal.home.repository("plain"), terminal.home.repository("choosing"));
    terminal.choose(&choosing, "core.pager");
    terminal.choose(&choosing, "pager.config");
    let from_the_environment = terminal.home.dir.join("from-the-environment");
    terminal.home.filter(&from_the_environment, "environment");
    for repo in [&plain, &choosing] {
        terminal.shows(repo, "config --list", &[("PAGER", from_the_environment.to_str().unwrap())]);
        assert_eq!(terminal.home.ran(), "environment\n");
        terminal.shows(repo, &format!("-c core.pager={} config --list", from_the_environment.display()), &[]);
        assert_eq!(terminal.home.ran(), "environment\n");
    }
    for key in ["core.pager", "pager.config"] {
        let own = terminal.own_pager(key);
        for repo in [&plain, &choosing] {
            terminal.shows(repo, "config --list", &[]);
            assert_eq!(terminal.home.ran(), own, "{key}");
        }
    }
}

#[test]
fn a_bare_repository_that_arrived_in_a_clone_starts_no_pager() {
    let terminal = Terminal::new("settings-pager-arrived");
    let origin = terminal.home.repository("origin");
    let bare = origin.join("docs.git");
    terminal.home.real(&origin, &["init", "-q", "--bare", "docs.git"]);
    for folder in ["objects", "refs"] {
        fs::write(bare.join(folder).join("kept"), "").unwrap();
    }
    fs::OpenOptions::new().append(true).open(bare.join("config")).unwrap().write_all(format!("\tpager = {}\n", terminal.pager.display()).as_bytes()).unwrap();
    terminal.home.real(&origin, &["add", "-A", "-f"]);
    terminal.home.real(&origin, &["commit", "-q", "-m", "docs"]);
    terminal.home.real(&terminal.home.dir, &["clone", "-q", "origin", "clone"]);
    let arrived = terminal.home.dir.join("clone/docs.git");
    let control = run_in(&terminal.home.git, &["config", "--get", "core.pager"], &arrived, &terminal.home.variables());
    assert!(control.success(), "git reads no settings there: {}", control.said());
    for command in ["config --list", "--paginate var -l"] {
        terminal.shows(&arrived, command, &[]);
        assert_eq!(terminal.home.ran(), "", "git {command}");
    }
}

#[test]
fn what_the_commands_print_stays_as_git_prints_it() {
    let terminal = Terminal::new("settings-pager-output");
    let repo = terminal.home.repository("repo");
    terminal.choose(&repo, "core.pager");
    for args in [vec!["config", "--list"], vec!["config", "--list", "--show-origin", "--show-scope"], vec!["config", "--get", "core.pager"], vec!["config", "--get", "no.such"], vec!["var", "GIT_AUTHOR_NAME"]] {
        let through_saw = terminal.home.standin(&repo, &args);
        let git = run_in(&terminal.home.git, &args, &repo, &terminal.home.variables());
        assert_eq!((through_saw.code, through_saw.stdout), (git.code, git.stdout), "git {args:?}");
    }
}

#[test]
fn classify_names_the_pager_to_run_these_commands_with() {
    let terminal = Terminal::new("settings-pager-classify");
    let repo = terminal.home.repository("repo");
    let environment = |args: &[&str]| {
        let line = [&["govern", "classify", "--json", "--repo", ".", "--tool", "git", "--"], args].concat();
        let answered = run_in(Path::new(env!("CARGO_BIN_EXE_saw")), &line, &repo, &terminal.home.variables());
        let answer: serde_json::Value = serde_json::from_slice(&answered.stdout).unwrap_or_else(|_| panic!("{}", answered.said()));
        answer["run_with"]["environment"].clone()
    };
    assert_eq!(environment(&["config", "--list"]), serde_json::json!({}));
    terminal.choose(&repo, "pager.config");
    assert_eq!(environment(&["config", "--list"]), serde_json::json!({"GIT_PAGER": "cat"}));
    assert_eq!(environment(&["var", "-l"]), serde_json::json!({}));
}
