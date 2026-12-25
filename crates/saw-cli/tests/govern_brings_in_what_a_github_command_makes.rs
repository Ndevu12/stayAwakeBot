#![cfg(unix)]
//! A GitHub command saw checks in its copy brings into the open folder the branch, its upstream and
//! the files it made, and a branch a governed git command makes keeps the upstream git gave it.

mod support;

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use serde_json::Value;
use support::{Output, real_git, run_in, sandbox_path, sandbox_variables, script, variable, work_folder};

const SAW: &str = env!("CARGO_BIN_EXE_saw");
const ELSEWHERE: &str = "https://example.invalid/someone/fork.git";

/// A clone a commit behind its origin, which also holds a branch `feature`, and a gh that does in
/// the clone what the real one does for each command these tests run.
struct Project {
    _sandbox: Isolated,
    dir: PathBuf,
    clone: PathBuf,
    git: PathBuf,
    variables: Vec<(OsString, OsString)>,
}

impl Project {
    fn new(name: &str) -> Project {
        let sandbox = Isolated::new(name).unwrap();
        let (git, dir) = (real_git(&sandbox), work_folder(&sandbox));
        let home = PathBuf::from(sandbox.sandbox().env().home());
        fs::create_dir_all(&home).unwrap();
        fs::write(home.join(".gitconfig"), "[user]\n\tname = Operator\n\temail = operator@example.invalid\n[init]\n\tdefaultBranch = main\n").unwrap();
        let tools = dir.join("tools");
        fs::create_dir_all(&tools).unwrap();
        script(&tools.join("gh"), &gh_script(&git));
        let mut path = tools.into_os_string();
        path.push(":");
        path.push(sandbox_path(&sandbox));
        let mut variables = sandbox_variables(&sandbox);
        variables.extend([variable("PATH", path), variable("GIT_CONFIG_NOSYSTEM", "1")]);
        let project = Project { _sandbox: sandbox, clone: dir.join("clone"), dir, git, variables };
        let (seed, origin) = (project.dir.join("seed"), project.dir.join("origin.git"));
        fs::create_dir_all(&seed).unwrap();
        project.real(&seed, &["init", "-q"]);
        project.committed(&seed, "a.txt");
        project.real(&project.dir, &["clone", "-q", "--bare", &text(&seed), &text(&origin)]);
        project.real(&project.dir, &["clone", "-q", &text(&origin), &text(&project.clone)]);
        project.real(&project.clone, &["config", "remote.origin.gh-resolved", "base"]);
        project.real(&seed, &["remote", "add", "origin", &text(&origin)]);
        project.committed(&seed, "b.txt");
        project.real(&seed, &["switch", "-q", "-c", "feature"]);
        project.committed(&seed, "c.txt");
        project.real(&seed, &["push", "-q", "origin", "main", "feature"]);
        project
    }

    fn real(&self, folder: &Path, args: &[&str]) -> String {
        let done = run_in(&self.git, args, folder, &self.variables);
        assert!(done.success(), "git {args:?}: {}", done.said());
        String::from_utf8_lossy(&done.stdout).trim().to_string()
    }

    fn committed(&self, repo: &Path, file: &str) {
        fs::write(repo.join(file), format!("{file}\n")).unwrap();
        self.real(repo, &["add", file]);
        self.real(repo, &["commit", "-q", "-m", file]);
    }

    fn saw(&self, args: &[&str]) -> Output {
        run_in(Path::new(SAW), args, &self.clone, &self.variables)
    }

    /// Check a command as `saw govern prepare` does and bring it in as `saw govern apply` does, and
    /// give the verdict and the outcome.
    fn brought_in(&self, tool: &str, command: &[&str]) -> (String, String) {
        let holding = self.dir.join(format!("holding-{}", command.join("-")));
        let (repo, into) = (text(&self.clone), text(&holding));
        let asked = ["govern", "prepare", "--json", "--repo", &repo, "--into", &into, "--tool", tool, "--no-one-to-ask", "--"];
        let prepared = answer(&self.saw(&[&asked, command].concat()));
        let verdict = prepared["scan"]["results"][0]["verdict"].as_str().unwrap_or_else(|| panic!("{prepared}")).to_string();
        let state = prepared["state_id"].as_str().unwrap_or_else(|| panic!("{prepared}")).to_string();
        let applied = answer(&self.saw(&["govern", "apply", "--json", "--repo", &repo, "--into", &into, "--expect", &state]));
        (verdict, applied["outcome"].as_str().unwrap_or_else(|| panic!("{applied}")).to_string())
    }

    fn upstream_of(&self, branch: &str) -> String {
        let done = run_in(&self.git, &["rev-parse", "--abbrev-ref", &format!("{branch}@{{upstream}}")], &self.clone, &self.variables);
        String::from_utf8_lossy(if done.success() { &done.stdout } else { &done.stderr }).trim().to_string()
    }
}

/// Write a gh that, in a copy holding the clone's choice of repository, syncs the branch, checks a
/// pull request out (13 from an address the clone has no remote for) or downloads a file.
fn gh_script(git: &Path) -> String {
    format!(
        "#!/bin/sh\ngit={git:?}\n[ \"$(\"$git\" config --get remote.origin.gh-resolved)\" = base ] || exit 1\ncase \"$1 $2\" in\n\
         'repo sync') \"$git\" fetch -q origin && \"$git\" merge -q --ff-only '@{{u}}' ;;\n\
         'pr checkout') if [ \"$3\" = 13 ]; then \"$git\" fetch -q origin feature && \"$git\" switch -q -c fork-13 FETCH_HEAD \
         && \"$git\" config branch.fork-13.remote {ELSEWHERE} && \"$git\" config branch.fork-13.merge refs/heads/feature; \
         else \"$git\" fetch -q origin feature:refs/remotes/origin/feature && \"$git\" switch -q -c \"pr-$3\" --track origin/feature; fi ;;\n\
         'release download') printf 'asset\\n' > asset.bin ;;\n*) exit 1 ;;\nesac\n"
    )
}

fn answer(done: &Output) -> Value {
    serde_json::from_slice(&done.stdout).unwrap_or_else(|_| panic!("{}", done.said()))
}

fn text(path: &Path) -> String {
    path.display().to_string()
}

fn clean_and_brought_in() -> (String, String) {
    ("clean".to_string(), "brought_in".to_string())
}

#[test]
fn a_branch_gh_checks_out_arrives_with_its_upstream() {
    let project = Project::new("govern-gh-pr-checkout");
    assert_eq!(project.brought_in("gh", &["pr", "checkout", "12"]), clean_and_brought_in());
    assert!(project.clone.join("c.txt").is_file());
    assert_eq!(project.upstream_of("pr-12"), "origin/feature");
}

#[test]
fn a_branch_git_makes_to_follow_a_remote_branch_arrives_with_its_upstream() {
    let project = Project::new("govern-git-track");
    project.real(&project.clone, &["fetch", "-q"]);
    assert_eq!(project.brought_in("git", &["switch", "-c", "t2", "--track", "origin/feature"]), clean_and_brought_in());
    assert_eq!(project.upstream_of("t2"), "origin/feature");
    project.real(&project.clone, &["switch", "-q", "main"]);
    project.real(&project.clone, &["branch", "-q", "-D", "t2"]);
    assert_eq!(project.brought_in("git", &["checkout", "feature"]), clean_and_brought_in());
    assert_eq!(project.upstream_of("feature"), "origin/feature");
}

#[test]
fn a_branch_that_follows_an_address_the_folder_has_no_remote_for_arrives_following_nothing() {
    let project = Project::new("govern-gh-fork");
    assert_eq!(project.brought_in("gh", &["pr", "checkout", "13"]), clean_and_brought_in());
    assert!(project.clone.join("c.txt").is_file());
    assert!(project.upstream_of("fork-13").contains("no upstream"), "{}", project.upstream_of("fork-13"));
    let settings = fs::read_to_string(project.clone.join(".git/config")).unwrap();
    assert!(!settings.contains("fork-13") && !settings.contains(ELSEWHERE), "{settings}");
}

#[test]
fn gh_repo_sync_brings_the_branch_up_to_its_upstream() {
    let project = Project::new("govern-gh-repo-sync");
    assert_eq!(project.brought_in("gh", &["repo", "sync"]), clean_and_brought_in());
    assert!(project.clone.join("b.txt").is_file());
    assert_eq!(project.upstream_of("main"), "origin/main");
}

#[test]
fn a_file_gh_downloads_is_brought_in() {
    let project = Project::new("govern-gh-download");
    assert_eq!(project.brought_in("gh", &["release", "download", "v1"]), clean_and_brought_in());
    assert_eq!(fs::read_to_string(project.clone.join("asset.bin")).unwrap(), "asset\n");
}
