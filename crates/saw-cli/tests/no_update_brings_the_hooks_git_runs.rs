#![cfg(unix)]
//! An update that holds files where saw once kept its hooks folder starts none of them, wherever the
//! home folder and the state folder lie, and saw makes no folder in the repository.

mod support;

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::{real_git, run_in, sandbox_path, sandbox_variables, script, took, variable, work_folder, STANDIN};

const HOOKS: [&str; 6] = ["post-merge", "post-checkout", "post-commit", "post-index-change", "pre-merge-commit", "reference-transaction"];

/// A clone that fetched an update with a script under each hook's name, and has not merged it.
struct Fetched {
    clone: PathBuf,
    ran: PathBuf,
    git: PathBuf,
    variables: Vec<(OsString, OsString)>,
}

impl Fetched {
    fn new(sandbox: &Isolated) -> Fetched {
        let work = work_folder(sandbox);
        let (origin, clone, ran) = (work.join("origin"), work.join("clone"), work.join("ran.log"));
        let mut variables = sandbox_variables(sandbox);
        variables.extend([variable("PATH", sandbox_path(sandbox)), variable("GIT_CONFIG_NOSYSTEM", "1")]);
        variables.extend(["AUTHOR", "COMMITTER"].iter().flat_map(|who| [variable(&format!("GIT_{who}_NAME"), "Ada"), variable(&format!("GIT_{who}_EMAIL"), "ada@example.test")]));
        let made = Fetched { clone, ran, git: real_git(sandbox), variables };
        fs::create_dir_all(&origin).unwrap();
        made.real(&origin, &["init", "-q", "-b", "main"]);
        made.real(&origin, &["commit", "-q", "--allow-empty", "-m", "start"]);
        made.real(&work, &["clone", "-q", &origin.to_string_lossy(), &made.clone.to_string_lossy()]);
        let hooks = origin.join(".local/state/saw/git-runs-no-hooks");
        fs::create_dir_all(&hooks).unwrap();
        for hook in HOOKS {
            script(&hooks.join(hook), &format!("#!/bin/sh\necho {hook} >> {:?}\n", made.ran));
        }
        made.real(&origin, &["add", "-A"]);
        made.real(&origin, &["commit", "-q", "-m", "update"]);
        made.real(&made.clone, &["fetch", "-q"]);
        made
    }

    fn real(&self, folder: &Path, args: &[&str]) {
        let done = run_in(&self.git, args, folder, &self.variables);
        assert!(done.success(), "git {args:?}: {}", done.said());
    }

    /// Run governed git in the clone with these variables in place of the sandbox's own.
    fn governed(&self, args: &[&str], changed: &[(OsString, OsString)]) -> support::Output {
        let mut variables: Vec<_> = self.variables.iter().filter(|(name, _)| name != "XDG_STATE_HOME").cloned().collect();
        variables.push(variable("SAW_REAL_GIT", &self.git));
        for (name, value) in changed {
            variables.retain(|(given, _)| given != name);
            variables.push((name.clone(), value.clone()));
        }
        run_in(Path::new(STANDIN), &[&["git"], args].concat(), &self.clone, &variables)
    }
}

/// Merge the fetched update with these variables, then run three more commands in the clone.
fn starts_none_of_its_hooks(name: &str, changed: &dyn Fn(&Fetched) -> Vec<(OsString, OsString)>) {
    let sandbox = Isolated::new(&format!("hooks-of-an-update-{name}")).unwrap();
    let fetched = Fetched::new(&sandbox);
    let changed = changed(&fetched);
    let before = fetched.governed(&["status", "--short"], &changed);
    assert!(before.success() && before.stdout.is_empty(), "{name}: {} {}", String::from_utf8_lossy(&before.stdout), before.said());
    for args in [&["merge", "--ff-only", "origin/main"][..], &["checkout", "-q", "-b", "next"], &["commit", "-q", "--allow-empty", "-m", "mine"], &["status", "--short"]] {
        let done = fetched.governed(args, &changed);
        assert!(done.success(), "{name}: git {args:?}: {}", done.said());
        assert_eq!(took(&fetched.ran), None, "{name}: git {args:?} started a hook of the update");
    }
    assert!(fetched.clone.join(".local/state/saw/git-runs-no-hooks/post-merge").is_file());
}

#[test]
fn a_state_folder_in_the_repository_starts_none_of_its_hooks() {
    starts_none_of_its_hooks("state", &|fetched| vec![variable("XDG_STATE_HOME", fetched.clone.join(".local/state"))]);
    starts_none_of_its_hooks("state-relative", &|_| vec![variable("XDG_STATE_HOME", ".local/state")]);
}

#[test]
fn a_home_folder_that_is_the_repository_starts_none_of_its_hooks() {
    starts_none_of_its_hooks("home", &|fetched| vec![variable("HOME", &fetched.clone)]);
    starts_none_of_its_hooks("home-empty", &|_| vec![variable("HOME", "")]);
    starts_none_of_its_hooks("home-relative", &|_| vec![variable("HOME", ".")]);
}
