#![cfg(unix)]
//! The stand-in tells a caller that captures its output once per fingerprint at a terminal, and every
//! time elsewhere, still asks a person, and reuses a fingerprint only while nothing it was read from changed.

mod support;

use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use saw_git::command_typing::git_reads::Git as Reads;
use saw_git::folder_guard::fingerprint::read_from::state_of;
use saw_git::folder_guard::{may_reuse, command_key, fingerprint, fingerprint_read_from, Environment, ReadFrom};
use saw_domains::govern::kept_settings;
use saw_platform::env::Environment as SawEnvironment;
use saw_platform::sandbox::stores::Stores;
use saw_platform::sandbox::Isolated;
use support::{linked_as, real_git, run_in, sandbox_path, script, variable, work_folder, Output};

/// One change to a repository, by what it changes.
type Change = (&'static str, Box<dyn Fn(&Repository)>);

const RUNS_AS_TYPED: &str = r#"{"passthrough":true,"reason":"the command brings no files in"}"#;

struct Repository {
    sandbox: Isolated,
    dir: PathBuf,
    repo: PathBuf,
    log: PathBuf,
    git: PathBuf,
}

impl Repository {
    fn new(name: &str) -> Repository {
        let sandbox = Isolated::new(name).unwrap();
        let (git, dir) = (real_git(&sandbox), work_folder(&sandbox));
        let (repo, log) = (dir.join("repo"), dir.join("programs.log"));
        std::fs::write(dir.join(".gitconfig"), "[user]\n\tname = Operator\n\temail = operator@example.invalid\n").unwrap();
        std::fs::create_dir_all(repo.join(".husky/_")).unwrap();
        let made = Repository { sandbox, dir, repo, log, git };
        made.real(&["init", "-q", "-b", "main", "."]);
        made.real(&["config", "core.hooksPath", ".husky/_"]);
        script(&made.repo.join(".husky/_/pre-commit"), &format!("#!/bin/sh\necho hook >> {:?}\n", made.log));
        std::fs::write(made.repo.join("notes.txt"), "one\n").unwrap();
        made.real(&["add", "."]);
        script(&made.dir.join("fake-saw"), &format!("#!/bin/sh\necho \"$@\" >> {:?}\nprintf '%s\\n' '{RUNS_AS_TYPED}'\n", made.dir.join("saw.log")));
        made
    }

    fn variables(&self) -> Vec<(OsString, OsString)> {
        vec![
            variable("HOME", &self.dir),
            variable("PATH", sandbox_path(&self.sandbox)),
            variable("GIT_CONFIG_NOSYSTEM", "1"),
            variable("GIT_CONFIG_GLOBAL", self.dir.join(".gitconfig")),
            variable("XDG_CONFIG_HOME", self.dir.join("config")),
            variable("XDG_STATE_HOME", self.dir.join("state")),
            variable("XDG_CACHE_HOME", self.dir.join("cache")),
        ]
    }

    fn environ(&self) -> Environment {
        self.variables().into_iter().map(|(name, value)| (name.to_string_lossy().into_owned(), value.to_string_lossy().into_owned())).collect()
    }

    fn real(&self, args: &[&str]) {
        assert!(run_in(&self.git, args, &self.repo, &self.variables()).success(), "git {args:?}");
    }

    fn standin_variables(&self) -> Vec<(OsString, OsString)> {
        let mut variables = self.variables();
        variables.extend([
            variable("SAW_REAL_GIT", &self.git),
            variable("SAW_BIN", self.dir.join("fake-saw")),
            variable("SAW_GOVERN_SYSTEM", "1"),
        ]);
        variables
    }

    /// Run the stand-in with its output captured.
    fn captured(&self, args: &[&str]) -> Output {
        run_in(&linked_as(&self.sandbox, "git"), args, &self.repo, &self.standin_variables())
    }

    /// Run the stand-in at a terminal of its own.
    fn at_a_terminal(&self, args: &str) -> Output {
        let command = format!("{} {args}", linked_as(&self.sandbox, "git").display());
        run_in(Path::new("/usr/bin/script"), &["-qec", &command, "/dev/null"], &self.repo, &self.standin_variables())
    }

    /// Run the stand-in at a terminal with its output piped to `cat` and its errors redirected.
    fn piped_at_a_terminal(&self, args: &str, errors: &str) -> Output {
        self.at_a_terminal(&format!("{args} {errors} | cat"))
    }

    fn told_record(&self) -> PathBuf {
        let environment = SawEnvironment::from_os_variables(self.variables());
        kept_settings::record_path(&Stores::new(&environment)).with_file_name("told-settings.json")
    }

    fn commit(&self, message: &str) -> Output {
        std::fs::write(self.repo.join("notes.txt"), format!("{message}\n")).unwrap();
        let done = self.captured(&["commit", "-q", "-a", "-m", message]);
        assert!(done.success(), "{}", done.said());
        done
    }

    fn ran(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    fn asked_saw(&self) -> String {
        std::fs::read_to_string(self.dir.join("saw.log")).unwrap_or_default()
    }

    fn reads(&self) -> Reads {
        Reads::new(&self.environ()).running(&self.git)
    }

    /// Read the fingerprint with what it was read from, for `git status` in the repository.
    fn read_from(&self, environ: &Environment) -> ReadFrom {
        let reads = || Reads::new(environ).running(&self.git);
        let read = fingerprint_read_from(&reads, &self.git, &self.repo, &["status".to_string()], environ).unwrap().unwrap();
        read.1.expect("the fingerprint names everything it was read from")
    }

    fn key(&self, environ: &Environment) -> String {
        command_key(&self.repo, &["status".to_string()], environ, &self.git).unwrap()
    }

    /// Tell whether a fingerprint read before still holds once a change is made.
    fn holds_after(&self, change: impl FnOnce(&Repository)) -> bool {
        let environ = self.environ();
        let read_from = self.read_from(&environ);
        assert!(read_from.still_holds(&self.key(&environ)), "a fingerprint did not hold while nothing changed");
        change(self);
        read_from.still_holds(&self.key(&environ))
    }
}

fn told(done: &Output) -> bool {
    done.said().contains("saw govern trust") || String::from_utf8_lossy(&done.stdout).contains("saw govern trust")
}

#[cfg(target_os = "linux")]
#[test]
fn a_caller_that_pipes_its_output_at_a_terminal_is_told_once_then_again_when_the_settings_change() {
    let repository = Repository::new("standin-told-once");
    assert!(told(&repository.piped_at_a_terminal("status --short", "")), "the first call was not told");
    assert!(!told(&repository.piped_at_a_terminal("status --short", "")), "a second call was told again");
    assert!(!told(&repository.piped_at_a_terminal("rev-parse --git-dir", "")), "another command was told again");
    script(&repository.repo.join(".husky/_/pre-push"), "#!/bin/sh\nexit 0\n");
    assert!(told(&repository.piped_at_a_terminal("status --short", "")), "changed settings were not told");
    assert!(!told(&repository.piped_at_a_terminal("status --short", "")), "changed settings were told twice");
}

#[cfg(target_os = "linux")]
#[test]
fn a_notice_thrown_away_or_closed_is_not_counted_as_told() {
    let repository = Repository::new("standin-told-thrown-away");
    for errors in ["2>/dev/null", "2>&-"] {
        repository.piped_at_a_terminal("status --short", errors);
        assert!(!repository.told_record().exists(), "a notice written with {errors} was recorded as told");
    }
    assert!(told(&repository.piped_at_a_terminal("status --short", "")), "a terminal was not told after the notice was thrown away");
}

#[test]
fn a_caller_whose_errors_go_to_a_pipe_is_told_every_time_and_nothing_is_recorded() {
    let repository = Repository::new("standin-told-pipe");
    for _ in 0..2 {
        assert!(told(&repository.captured(&["status", "--short"])), "a caller reading a pipe was not told");
    }
    assert!(!repository.told_record().exists(), "a notice written to a pipe was recorded as told");
}

#[cfg(target_os = "linux")]
#[test]
fn a_person_at_a_terminal_is_still_asked_after_a_captured_caller_was_told() {
    let repository = Repository::new("standin-told-terminal");
    assert!(told(&repository.captured(&["status", "--short"])));
    for _ in 0..2 {
        std::fs::remove_file(repository.dir.join("saw.log")).ok();
        repository.at_a_terminal("status --short");
        assert!(repository.asked_saw().contains("govern trust"), "the person at the terminal was not asked: {:?}", repository.asked_saw());
    }
}

#[test]
fn a_fingerprint_read_before_runs_the_settings_stripped_as_one_read_anew() {
    let repository = Repository::new("standin-told-strips");
    for message in ["two", "three", "four"] {
        repository.commit(message);
        assert_eq!(repository.ran(), "", "a hook ran on commit {message}");
    }
    let environ = repository.environ();
    let fresh = fingerprint(&repository.reads(), &repository.repo, &["status".to_string()], &environ).unwrap().unwrap();
    let reads = || Reads::new(&environ).running(&repository.git);
    let (read, _) = fingerprint_read_from(&reads, &repository.git, &repository.repo, &["status".to_string()], &environ).unwrap().unwrap();
    assert_eq!(read, fresh, "the fingerprint read with what it was read from differs from one read anew");
}

#[test]
fn every_file_the_settings_come_from_changes_the_key() {
    let changes: Vec<Change> = vec![
        ("an included file", Box::new(|repository: &Repository| {
            std::fs::write(repository.dir.join("included.cfg"), "[core]\n\tfsmonitor = /bin/true\n").unwrap();
        })),
        ("a file included by a path beside the settings file", Box::new(|repository: &Repository| {
            std::fs::write(repository.repo.join(".git/beside.cfg"), "[core]\n\tfsmonitor = /bin/true\n").unwrap();
        })),
        ("a hook added", Box::new(|repository: &Repository| script(&repository.repo.join(".husky/_/pre-push"), "#!/bin/sh\n"))),
        ("a hook changed", Box::new(|repository: &Repository| script(&repository.repo.join(".husky/_/pre-commit"), "#!/bin/sh\necho changed\n"))),
        ("a hook's mode changed", Box::new(|repository: &Repository| {
            std::fs::set_permissions(repository.repo.join(".husky/_/pre-commit"), std::fs::Permissions::from_mode(0o644)).unwrap();
        })),
        ("info/attributes", Box::new(|repository: &Repository| {
            std::fs::create_dir_all(repository.repo.join(".git/info")).unwrap();
            std::fs::write(repository.repo.join(".git/info/attributes"), "* filter=crypt\n").unwrap();
        })),
        ("HEAD moving to a branch an includeIf names", Box::new(|repository: &Repository| repository.real(&["checkout", "-q", "-b", "feature"]))),
        ("a remote URL", Box::new(|repository: &Repository| repository.real(&["remote", "set-url", "origin", "https://example.invalid/other.git"]))),
        ("the operator's global settings", Box::new(|repository: &Repository| {
            std::fs::write(repository.dir.join(".gitconfig"), "[core]\n\thooksPath = /elsewhere\n").unwrap();
        })),
        ("an included file that was there", Box::new(|repository: &Repository| {
            std::fs::write(repository.dir.join("present.cfg"), "[core]\n\tfsmonitor = /bin/true\n").unwrap();
        })),
        ("a package.json a hook manager reads", Box::new(|repository: &Repository| {
            std::fs::write(repository.repo.join("package.json"), "{\"husky\":{}}\n").unwrap();
        })),
    ];
    for (index, (what, change)) in changes.into_iter().enumerate() {
        let repository = Repository::new(&format!("standin-key-file-{index}"));
        let local = repository.repo.join(".git/config");
        let mut config = std::fs::read_to_string(&local).unwrap();
        std::fs::write(repository.dir.join("present.cfg"), "").unwrap();
        std::fs::write(repository.repo.join(".git/beside.cfg"), "").unwrap();
        config.push_str(&format!("[include]\n\tpath = {}\n\tpath = beside.cfg\n", repository.dir.join("present.cfg").display()));
        config.push_str(&format!("[include]\n\tpath = {}\n[includeIf \"onbranch:feature\"]\n\tpath = {}\n[includeIf \"hasconfig:remote.*.url:https://example.invalid/other.git\"]\n\tpath = {}\n",
                                 repository.dir.join("included.cfg").display(), repository.dir.join("feature.cfg").display(), repository.dir.join("remote.cfg").display()));
        config.push_str("[remote \"origin\"]\n\turl = https://example.invalid/one.git\n");
        std::fs::write(&local, config).unwrap();
        assert!(!repository.holds_after(change), "{what} did not change the key");
    }
}

#[test]
fn every_variable_git_reads_settings_or_the_repository_from_changes_the_key() {
    let repository = Repository::new("standin-key-variables");
    let base = repository.environ();
    let read_from = repository.read_from(&base);
    assert!(read_from.still_holds(&repository.key(&base)));
    for name in ["GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM",
                 "GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                 "GIT_NAMESPACE", "GIT_CONFIG", "GIT_CONFIG_PARAMETERS", "GIT_CEILING_DIRECTORIES", "HOME", "XDG_CONFIG_HOME"] {
        let mut changed = base.clone();
        changed.insert(name.to_string(), "/changed".to_string());
        assert!(!read_from.still_holds(&repository.key(&changed)), "{name} did not change the key");
    }
}

#[test]
fn an_input_that_cannot_be_read_never_lets_a_fingerprint_be_reused() {
    let repository = Repository::new("standin-key-unreadable");
    let hooks = repository.repo.join(".husky/_");
    let held = repository.holds_after(|_| std::fs::set_permissions(&hooks, std::fs::Permissions::from_mode(0o000)).unwrap());
    std::fs::set_permissions(&hooks, std::fs::Permissions::from_mode(0o000)).unwrap();
    let state = state_of(&hooks);
    std::fs::set_permissions(&hooks, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(state, None, "a folder that cannot be read was given a state");
    assert!(!held, "a hooks folder that cannot be read let the fingerprint be reused");
}

#[test]
fn a_file_included_beside_the_settings_changes_the_key_from_a_subfolder() {
    let repository = Repository::new("standin-key-subfolder");
    let below = repository.repo.join("sub/deeper");
    std::fs::create_dir_all(&below).unwrap();
    std::fs::write(repository.repo.join(".git/beside.cfg"), "").unwrap();
    repository.real(&["config", "--add", "include.path", "beside.cfg"]);
    let environ = repository.environ();
    let status = ["status".to_string()];
    let reads = || Reads::new(&environ).running(&repository.git);
    let read_from = fingerprint_read_from(&reads, &repository.git, &below, &status, &environ).unwrap().unwrap().1.expect("read from a subfolder");
    let key = command_key(&below, &status, &environ, &repository.git).unwrap();
    assert!(read_from.still_holds(&key));
    std::fs::write(repository.repo.join(".git/beside.cfg"), "[core]\n\tfsmonitor = /bin/true\n").unwrap();
    assert!(!read_from.still_holds(&key), "a file included beside the settings did not change the key from a subfolder");
}

/// Make a repository at a folder whose settings start a program, or none.
fn repository_at(repository: &Repository, folder: &Path, program: Option<&str>) {
    std::fs::create_dir_all(folder).unwrap();
    assert!(run_in(&repository.git, &["init", "-q", "."], folder, &repository.variables()).success());
    if let Some(program) = program {
        assert!(run_in(&repository.git, &["config", "core.fsmonitor", program], folder, &repository.variables()).success());
    }
}

/// Point a link at a folder, replacing what it pointed at.
fn point(link: &Path, at: &Path) {
    std::fs::remove_file(link).ok();
    std::os::unix::fs::symlink(at, link).unwrap();
}

#[test]
fn a_link_swapped_on_the_way_to_the_repository_forces_a_fresh_read() {
    let repository = Repository::new("standin-key-links");
    let dir = &repository.dir;
    for side in ["a", "b"] {
        repository_at(&repository, &dir.join(side).join("x/repo"), (side == "b").then_some("/bin/evil.sh"));
    }
    std::fs::create_dir_all(dir.join("worktree")).unwrap();
    std::fs::write(dir.join("worktree/.git"), format!("gitdir: {}\n", dir.join("dotgit/.git").display())).unwrap();
    let cases: Vec<(&str, PathBuf, Vec<String>, PathBuf, PathBuf, PathBuf)> = vec![
        ("-C through a link", dir.clone(), vec!["-C".into(), "link/repo".into(), "status".into()], dir.join("link"), dir.join("a/x"), dir.join("b/x")),
        ("the current folder through a link", dir.join("link/repo"), vec!["status".into()], dir.join("link"), dir.join("a/x"), dir.join("b/x")),
        ("a parent link two levels up", dir.clone(), vec!["-C".into(), "parent/x/repo".into(), "status".into()], dir.join("parent"), dir.join("a"), dir.join("b")),
        ("a .git file naming a link", dir.join("worktree"), vec!["status".into()], dir.join("dotgit"), dir.join("a/x/repo"), dir.join("b/x/repo")),
    ];
    let environ = repository.environ();
    let reads = || Reads::new(&environ).running(&repository.git);
    for (what, folder, args, link, first, then) in cases {
        point(&link, &first);
        let read = fingerprint_read_from(&reads, &repository.git, &folder, &args, &environ).unwrap().unwrap();
        let read_from = read.1.unwrap_or_else(|| panic!("{what}: the fingerprint names everything it was read from"));
        let key = command_key(&folder, &args, &environ, &repository.git).unwrap();
        assert!(may_reuse(&repository.reads(), &folder, &args, &environ, &key, &read_from), "{what}: a fingerprint did not hold while nothing changed");
        point(&link, &then);
        let swapped = fingerprint(&repository.reads(), &folder, &args, &environ).unwrap().unwrap();
        assert!(swapped.named().contains(&"core.fsmonitor".to_string()), "{what}: the swapped repository's program was not found");
        assert!(!may_reuse(&repository.reads(), &folder, &args, &environ, &key, &read_from), "{what}: a swapped link kept the fingerprint");
    }
}

#[test]
fn a_nested_repository_git_no_longer_takes_forces_a_fresh_read() {
    let breaks: Vec<(&str, fn(&Path))> = vec![
        ("refs made unenterable", |git_dir| std::fs::set_permissions(git_dir.join("refs"), std::fs::Permissions::from_mode(0o644)).unwrap()),
        ("objects replaced by a file", |git_dir| {
            std::fs::remove_dir_all(git_dir.join("objects")).unwrap();
            std::fs::write(git_dir.join("objects"), "").unwrap();
        }),
        ("HEAD made invalid", |git_dir| std::fs::write(git_dir.join("HEAD"), "not a reference\n").unwrap()),
    ];
    for (index, (what, break_it)) in breaks.into_iter().enumerate() {
        let repository = Repository::new(&format!("standin-key-nested-{index}"));
        let (outer, inner) = (repository.dir.join("q"), repository.dir.join("q/a"));
        repository_at(&repository, &outer, Some("/bin/evil.sh"));
        repository_at(&repository, &inner, Some("/bin/good.sh"));
        let (environ, args) = (repository.environ(), vec!["status".to_string()]);
        let reads = || Reads::new(&environ).running(&repository.git);
        let read_from = fingerprint_read_from(&reads, &repository.git, &inner, &args, &environ).unwrap().unwrap().1.expect("read with what it was read from");
        let key = command_key(&inner, &args, &environ, &repository.git).unwrap();
        assert!(may_reuse(&repository.reads(), &inner, &args, &environ, &key, &read_from), "{what}: a fingerprint did not hold while nothing changed");
        break_it(&inner.join(".git"));
        let landed = fingerprint(&repository.reads(), &inner, &args, &environ).unwrap().unwrap();
        let reused = may_reuse(&repository.reads(), &inner, &args, &environ, &key, &read_from);
        std::fs::set_permissions(inner.join(".git/refs"), std::fs::Permissions::from_mode(0o755)).ok();
        assert!(landed.entries.iter().any(|entry| entry.iter().any(|field| field.contains("evil.sh"))), "{what}: git did not land on the outer repository");
        assert!(!reused, "{what}: the inner repository's fingerprint was used for the outer one");
    }
}

/// Date every tell in the told record this many seconds from now.
fn date_the_tells(repository: &Repository, from_now: i64) {
    let path = repository.told_record();
    let mut record: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    for told in record["told"].as_object_mut().unwrap().values_mut() {
        told["at"] = serde_json::json!(now + from_now);
    }
    std::fs::write(&path, record.to_string()).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn a_tell_from_before_today_or_from_the_future_tells_again() {
    let repository = Repository::new("standin-told-a-day");
    assert!(told(&repository.piped_at_a_terminal("status --short", "")), "the first call was not told");
    assert!(!told(&repository.piped_at_a_terminal("status --short", "")), "a second call was told again");
    date_the_tells(&repository, -(25 * 60 * 60));
    assert!(told(&repository.piped_at_a_terminal("status --short", "")), "a tell more than a day old still silenced the notice");
    assert!(!told(&repository.piped_at_a_terminal("status --short", "")), "the new tell was not recorded");
    date_the_tells(&repository, 60 * 60);
    assert!(told(&repository.piped_at_a_terminal("status --short", "")), "a tell dated in the future silenced the notice");
}
