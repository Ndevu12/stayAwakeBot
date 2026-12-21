//! A clone that fetched a commit from its upstream and has not pulled it, made with the sandbox's
//! real git, and a saw program that records being started and fails.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;

use super::{real_git, run_in, sandbox_path, sandbox_variables, script, variable, work_folder};

/// The file the upstream's newest commit adds.
pub const ARRIVING: &str = "arrived.txt";

/// A clone one fetched commit behind its upstream.
pub struct Upstream {
    pub clone: PathBuf,
    pub git: PathBuf,
    pub saw_started: PathBuf,
    variables: Vec<(OsString, OsString)>,
}

impl Upstream {
    /// Make an upstream with two commits and a clone of its first, in the sandbox's work folder.
    pub fn new(sandbox: &Isolated) -> Upstream {
        let (git, dir) = (real_git(sandbox), work_folder(sandbox));
        let home = PathBuf::from(sandbox.sandbox().env().home());
        fs::create_dir_all(&home).unwrap();
        fs::write(home.join(".gitconfig"), "[user]\n\tname = Operator\n\temail = operator@example.invalid\n[init]\n\tdefaultBranch = main\n").unwrap();
        let (origin, clone, saw) = (dir.join("origin"), dir.join("clone"), dir.join("recorded-saw"));
        script(&saw, &format!("#!/bin/sh\necho \"$@\" >> {:?}\nexit 1\n", dir.join("saw-started.log")));
        let mut variables = sandbox_variables(sandbox);
        variables.extend([variable("PATH", sandbox_path(sandbox)), variable("GIT_CONFIG_NOSYSTEM", "1"), variable("SAW_BIN", &saw)]);
        let made = Upstream { clone, git, saw_started: dir.join("saw-started.log"), variables };
        fs::create_dir_all(&origin).unwrap();
        made.committed(&origin, "notes.txt");
        made.real(&dir, &["clone", "-q", &origin.to_string_lossy(), &made.clone.to_string_lossy()]);
        made.committed(&origin, ARRIVING);
        made.real(&made.clone, &["fetch", "-q"]);
        made
    }

    /// Give the variables a governed command runs with: the sandbox's, and `SAW_BIN` naming the
    /// saw program that records being started.
    pub fn variables(&self) -> Vec<(OsString, OsString)> {
        self.variables.clone()
    }

    /// Tell whether the clone has the upstream's newest commit's file.
    pub fn arrived(&self) -> bool {
        self.clone.join(ARRIVING).is_file()
    }

    /// Tell whether the saw program `SAW_BIN` names was started.
    pub fn saw_was_started(&self) -> bool {
        self.saw_started.exists()
    }

    fn committed(&self, repo: &Path, file: &str) {
        if !repo.join(".git").exists() {
            self.real(repo, &["init", "-q", "."]);
        }
        fs::write(repo.join(file), "one line\n").unwrap();
        self.real(repo, &["add", file]);
        self.real(repo, &["commit", "-q", "-m", file]);
    }

    fn real(&self, folder: &Path, args: &[&str]) {
        let done = run_in(&self.git, args, folder, &self.variables);
        assert!(done.success(), "git {args:?}: {}", done.said());
    }
}
