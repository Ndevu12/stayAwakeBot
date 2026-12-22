//! A home whose git settings the stand-in reads, repositories in it whose programs write to one log,
//! and settings kept the way `saw govern trust` keeps them.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use saw_domains::govern::keeping_settings::{fingerprint_of, keep};
use saw_git::folder_guard::Fingerprint;
use saw_platform::env::Environment;
use saw_platform::sandbox::Isolated;

use super::{linked_as, linked_asking_a_saw_program_as, real_git, run_in, script, variable, work_folder, Output};

const RUNS_AS_TYPED: &str = r#"{"passthrough":true,"reason":"the command brings no files in"}"#;
const ONLY_GIT: &str = "only-git";
const SYSTEM_FOLDERS: &str = "/usr/bin:/bin";
pub const TOLD_HOW_TO_KEEP: &str = "saw govern trust";

/// A home folder with the operator's own git settings, a log every program writes to, and the real git.
pub struct Home {
    pub sandbox: Isolated,
    pub dir: PathBuf,
    pub log: PathBuf,
    pub git: PathBuf,
}

impl Home {
    /// Make a home in a sandbox whose git settings name the operator and nothing else.
    pub fn new(sandbox: Isolated) -> Home {
        let (git, dir) = (real_git(&sandbox), work_folder(&sandbox));
        let log = dir.join("programs.log");
        fs::create_dir_all(dir.join(ONLY_GIT)).unwrap();
        fs::create_dir_all(dir.join("config").join("gh")).unwrap();
        std::os::unix::fs::symlink(&git, dir.join(ONLY_GIT).join("git")).unwrap();
        fs::write(dir.join(".gitconfig"), "[user]\n\tname = Operator\n\temail = operator@example.invalid\n[init]\n\tdefaultBranch = main\n").unwrap();
        script(&dir.join("fake-saw"), &format!("#!/bin/sh\nprintf '%s\\n' '{RUNS_AS_TYPED}'\n"));
        Home { sandbox, dir, log, git }
    }

    /// Give the variables every git here runs with, the one git first on PATH and no sign-in of this machine in reach.
    pub fn variables(&self) -> Vec<(OsString, OsString)> {
        vec![
            variable("DBUS_SESSION_BUS_ADDRESS", "disabled:"),
            variable("GH_CONFIG_DIR", self.dir.join("config").join("gh")),
            variable("HOME", &self.dir),
            variable("PATH", format!("{}:{SYSTEM_FOLDERS}", self.dir.join(ONLY_GIT).display())),
            variable("GIT_CONFIG_NOSYSTEM", "1"),
            variable("GIT_CONFIG_GLOBAL", self.dir.join(".gitconfig")),
            variable("XDG_STATE_HOME", self.dir.join("state")),
            variable("XDG_CACHE_HOME", self.dir.join("cache")),
            variable("XDG_CONFIG_HOME", self.dir.join("config")),
        ]
    }

    /// Run the real git in a folder, and require that it succeeded.
    pub fn real(&self, folder: &Path, args: &[&str]) {
        let done = run_in(&self.git, args, folder, &self.variables());
        assert!(done.success(), "a setup git command failed: {}", done.said());
    }

    /// Make a repository with one commit in a folder of the home.
    pub fn repository(&self, name: &str) -> PathBuf {
        self.repository_at(&self.dir.join(name))
    }

    /// Make a repository at a path with one commit, whatever bytes the path's name holds.
    pub fn repository_at(&self, repo: &Path) -> PathBuf {
        let repo = repo.to_path_buf();
        fs::create_dir_all(&repo).unwrap();
        self.real(&repo, &["init", "-q", "."]);
        fs::write(repo.join("a"), "a\n").unwrap();
        self.real(&repo, &["add", "a"]);
        self.real(&repo, &["commit", "-q", "-m", "first"]);
        repo
    }

    /// Write a program that adds a line saying what ran to the log.
    pub fn program(&self, path: &Path, said: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        script(path, &format!("#!/bin/sh\necho {said} >> {:?}\n", self.log));
    }

    /// Write a filter that adds a line saying what ran to the log and passes its input through.
    pub fn filter(&self, path: &Path, said: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        script(path, &format!("#!/bin/sh\necho {said} >> {:?}\ncat\n", self.log));
    }

    /// Read the fingerprint `saw govern trust` reads for a folder.
    pub fn fingerprint(&self, folder: &Path) -> Result<Option<Fingerprint>, String> {
        fingerprint_of(&Environment::from_os_variables(self.variables()), folder)
    }

    /// Keep a folder's settings as `saw govern trust` keeps them on a yes.
    pub fn keep(&self, folder: &Path) {
        let found = self.fingerprint(folder).unwrap().expect("a repository");
        assert!(!found.is_empty(), "nothing to keep in {}", folder.display());
        assert!(keep(&Environment::from_os_variables(self.variables()), &found), "the record was not written");
    }

    /// Run git through the stand-in whose scripted saw answers that the command runs as typed, as saw
    /// answers a command it lets through.
    pub fn standin_letting_it_run(&self, folder: &Path, args: &[&str]) -> Output {
        let saw = self.dir.join("saw-letting-it-run");
        script(&saw, "#!/bin/sh\nprintf '%s\\n' '{\"passthrough\":true,\"reason\":\"lets it run\"}'\n");
        let mut variables = self.variables();
        variables.extend([variable("SAW_REAL_GIT", &self.git), variable("SAW_BIN", &saw), variable("SAW_GOVERN_HOLDING", self.dir.join("holding"))]);
        run_in(&linked_asking_a_saw_program_as(&self.sandbox, "git"), args, folder, &variables)
    }

    /// Run git through the stand-in in a folder.
    pub fn standin(&self, folder: &Path, args: &[&str]) -> Output {
        self.standin_with(folder, args, &[])
    }

    /// Run git through the stand-in in a folder, with more variables set.
    pub fn standin_with(&self, folder: &Path, args: &[&str], more: &[(OsString, OsString)]) -> Output {
        let mut variables = self.variables();
        variables.extend([
            variable("SAW_REAL_GIT", &self.git),
            variable("SAW_BIN", self.dir.join("fake-saw")),
            variable("SAW_GOVERN_HOLDING", self.dir.join("holding")),
        ]);
        variables.extend(more.iter().cloned());
        run_in(&linked_as(&self.sandbox, "git"), args, folder, &variables)
    }

    /// Commit a change through the stand-in, and require that git committed it.
    pub fn commit(&self, repo: &Path) -> Output {
        let file = repo.join("a");
        fs::write(&file, fs::read_to_string(&file).unwrap() + "more\n").unwrap();
        let done = self.standin(repo, &["commit", "-q", "-a", "-m", "change"]);
        assert!(done.success(), "{}", done.said());
        done
    }

    /// Take what the programs wrote to the log since the last call.
    pub fn ran(&self) -> String {
        let text = fs::read_to_string(&self.log).unwrap_or_default();
        fs::write(&self.log, "").unwrap();
        text
    }
}
