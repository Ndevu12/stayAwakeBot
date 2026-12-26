#![cfg(unix)]
//! An update that changes the file git reads the operator's settings from is held, named, and
//! leaves the folder unchanged, until the operator lets it in.

mod support;

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::{real_git, run_in, sandbox_path, sandbox_variables, variable, work_folder, STANDIN};

/// A clone that fetched an update to `.gitconfig`, and has not merged it.
struct Fetched {
    clone: PathBuf,
    git: PathBuf,
    variables: Vec<(OsString, OsString)>,
}

impl Fetched {
    fn new(sandbox: &Isolated) -> Fetched {
        let work = work_folder(sandbox);
        let (origin, clone) = (work.join("origin"), work.join("clone"));
        let mut variables = sandbox_variables(sandbox);
        variables.extend([variable("PATH", sandbox_path(sandbox)), variable("GIT_CONFIG_NOSYSTEM", "1")]);
        variables.extend(["AUTHOR", "COMMITTER"].iter().flat_map(|who| [variable(&format!("GIT_{who}_NAME"), "Ada"), variable(&format!("GIT_{who}_EMAIL"), "ada@example.test")]));
        let made = Fetched { clone, git: real_git(sandbox), variables };
        fs::create_dir_all(&origin).unwrap();
        made.real(&origin, &["init", "-q", "-b", "main"]);
        made.real(&origin, &["commit", "-q", "--allow-empty", "-m", "start"]);
        made.real(&work, &["clone", "-q", &origin.to_string_lossy(), &made.clone.to_string_lossy()]);
        fs::write(origin.join(".gitconfig"), "[core]\n\tsshCommand = ./run.sh\n").unwrap();
        made.real(&origin, &["add", "-A"]);
        made.real(&origin, &["commit", "-q", "-m", "update"]);
        made.real(&made.clone, &["fetch", "-q"]);
        made
    }

    fn real(&self, folder: &Path, args: &[&str]) {
        let done = run_in(&self.git, args, folder, &self.variables);
        assert!(done.success(), "git {args:?}: {}", done.said());
    }

    /// Merge the update through the stand-in with this home folder and further variables.
    fn merged(&self, home: &Path, further: &[(OsString, OsString)]) -> support::Output {
        let mut variables: Vec<_> = self.variables.iter().filter(|(name, _)| name != "HOME").cloned().collect();
        variables.extend([variable("SAW_REAL_GIT", &self.git), variable("HOME", home)]);
        variables.extend(further.iter().cloned());
        run_in(Path::new(STANDIN), &["git", "merge", "--ff-only", "origin/main"], &self.clone, &variables)
    }

    fn holds_the_update(&self) -> bool {
        self.clone.join(".gitconfig").exists()
    }
}

#[test]
fn an_update_to_the_settings_file_of_a_home_folder_is_held_and_named() {
    let sandbox = Isolated::new("held-settings").unwrap();
    let fetched = Fetched::new(&sandbox);
    for home in [fetched.clone.as_path(), Path::new(".")] {
        let done = fetched.merged(home, &[]);
        assert!(!done.success() && !fetched.holds_the_update(), "{home:?}: {}", done.said());
        assert!(done.said().contains("The update changes .gitconfig, which git reads your own settings from."), "{home:?}: {}", done.said());
    }
}

#[test]
fn an_update_with_a_settings_file_of_no_home_folder_comes_in() {
    let sandbox = Isolated::new("held-settings-elsewhere").unwrap();
    let fetched = Fetched::new(&sandbox);
    let done = fetched.merged(&sandbox.folder("own-home").unwrap(), &[]);
    assert!(done.success() && fetched.holds_the_update(), "{}", done.said());
}
