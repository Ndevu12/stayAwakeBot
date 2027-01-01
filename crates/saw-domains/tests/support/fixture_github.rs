//! A stand-in GitHub for the collection tests: local fixture repositories by slug, their push logs,
//! and saw's git for the mirrors.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_domains::investigate::collect::{ActivitySource, CollectRun, Collected, RepositoryCopier, collect_repositories};
use saw_git::branch_deletion::BranchTip;
use saw_git::remote::GitRunner;
use saw_git::{Folders, Git};
use saw_platform::network::github::repositories::Account;
use saw_platform::programs::{Asker, FolderAsker};
use saw_platform::sandbox::Isolated;
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;

pub const SLUG: &str = "your-org/your-repo";
pub const EMPTY_SLUG: &str = "your-org/empty-repo";
pub const UNSERVED: &str = "dddddddddddddddddddddddddddddddddddddddd";
pub const NO_COMMIT: &str = "0000000000000000000000000000000000000000";

/// Runs the fixture's own git in a folder, hooks off, and gives whether it succeeded and what it printed.
pub fn git_in(git: &Git, folder: &Path, args: &[&str]) -> (bool, String, String) {
    let mut environment = git.inherited.clone();
    environment.insert("GIT_CONFIG_GLOBAL".into(), "/dev/null".into());
    let asker = FolderAsker { folder: folder.to_path_buf(), environment, input: None, timeout: Duration::from_secs(60) };
    let program = saw_git::real_git(&git.inherited).expect("git is on PATH").display().to_string();
    let settings = ["-c", "core.hooksPath=/dev/null", "-c", "user.name=Ada", "-c", "user.email=ada@example.test", "-c", "commit.gpgsign=false"];
    let argv: Vec<String> = std::iter::once(program).chain(settings.iter().chain(args).map(|arg| arg.to_string())).collect();
    let done = asker.ask(&argv).expect("git ran and finished in time");
    (done.code == Some(0), String::from_utf8_lossy(&done.stdout).trim().to_string(), String::from_utf8_lossy(&done.stderr).into_owned())
}

/// Runs the fixture's own git as `git_in` does, and gives what it printed once it succeeded.
pub fn must(git: &Git, folder: &Path, args: &[&str]) -> String {
    let (succeeded, printed, said) = git_in(git, folder, args);
    assert!(succeeded, "git {args:?}: {said}");
    printed
}

/// A fixture GitHub: the repositories by slug, their push logs, and saw's git for the mirrors.
pub struct FixtureGithub {
    pub git: Git,
    pub origins: Vec<(String, PathBuf, Option<String>)>,
}

impl FixtureGithub {
    pub fn new(isolated: &Isolated) -> FixtureGithub {
        let mut env = isolated.sandbox().env().os_variables().clone();
        env.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
        let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
        FixtureGithub { git: Git::new(folders, env), origins: Vec::new() }
    }

    pub fn origin(&self, slug: &str) -> &Path {
        &self.origins.iter().find(|(named, _, _)| named == slug).expect("a fixture repository").1
    }
}

impl ActivitySource for FixtureGithub {
    fn repositories(&self, _: Account<'_>) -> Result<Vec<String>, String> {
        Ok(self.origins.iter().map(|(slug, _, _)| slug.clone()).collect())
    }

    fn activity(&self, slug: &str) -> Result<Vec<Value>, String> {
        let log = self.origins.iter().find(|(named, _, _)| named == slug).and_then(|(_, _, log)| log.clone()).ok_or("GitHub API error: 404")?;
        Ok(loads(&log).unwrap().as_list().unwrap().iter().collect())
    }
}

impl RepositoryCopier for FixtureGithub {
    fn mirror(&self, slug: &str, destination: &Path) -> bool {
        must(&self.git, destination.parent().unwrap(), &["clone", "-q", "--mirror", "--no-local", &self.origin(slug).to_string_lossy(), &destination.to_string_lossy()]);
        true
    }

    fn branches(&self, slug: &str) -> Option<Vec<BranchTip>> {
        let listed = must(&self.git, self.origin(slug), &["for-each-ref", "--format=%(refname:strip=2) %(objectname)", "refs/heads"]);
        let tips = listed.lines().filter_map(|line| line.split_once(' ')).map(|(name, commit)| BranchTip { name: name.into(), commit: commit.into() });
        Some(tips.collect())
    }

    fn fetch_commits(&self, slug: &str, mirror: &Path, commits: &[String]) {
        let origin = self.origin(slug).to_string_lossy().into_owned();
        for commit in commits {
            git_in(&self.git, mirror, &["fetch", "-q", "--no-tags", &origin, commit]);
        }
    }

    fn runner(&self) -> &dyn GitRunner {
        &self.git
    }
}

/// Adds a repository whose push log names a commit on no ref, a pull-request head and an unserved id.
pub fn infected_repository(isolated: &Isolated, github: &mut FixtureGithub) -> (String, String) {
    let origin = isolated.folder("origins/your-repo").unwrap();
    let git = &github.git;
    must(git, &origin, &["init", "-q", "-b", "main"]);
    must(git, &origin, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
    fs::write(origin.join("a.txt"), "one\n").unwrap();
    must(git, &origin, &["add", "a.txt"]);
    must(git, &origin, &["commit", "-qm", "first"]);
    let first = must(git, &origin, &["rev-parse", "HEAD"]);
    must(git, &origin, &["commit", "-q", "--allow-empty", "-m", "pulled"]);
    let pulled = must(git, &origin, &["rev-parse", "HEAD"]);
    must(git, &origin, &["update-ref", "refs/pull/1/head", &pulled]);
    must(git, &origin, &["commit", "-q", "--allow-empty", "-m", "erased"]);
    let erased = must(git, &origin, &["rev-parse", "HEAD"]);
    must(git, &origin, &["reset", "-q", "--hard", &first]);
    let log = format!(
        r#"[{{"activity_type": "force_push", "ref": "refs/heads/main", "before": "{erased}", "after": "{first}", "actor": {{"login": "someone"}}}},
            {{"activity_type": "push", "ref": "refs/heads/main", "before": "{pulled}", "after": "{erased}"}},
            {{"activity_type": "branch_creation", "ref": "refs/heads/gone", "before": "{NO_COMMIT}", "after": "{UNSERVED}"}}]"#
    );
    github.origins.push((SLUG.into(), origin, Some(log)));
    (erased, pulled)
}

pub fn collect(isolated: &Isolated, github: &FixtureGithub, slugs: &[&str]) -> (Collected, PathBuf, Vec<String>) {
    let evidence = isolated.folder("out").unwrap().join("evidence");
    let mirrors = isolated.sandbox().scratch().new_dir("an investigation", None).unwrap();
    let run = CollectRun { saw_version: "9.9.9", collected_at: "2026-12-31T00:00:00Z", evidence: &evidence, mirrors: &mirrors };
    let mut warnings = Vec::new();
    let slugs: Vec<String> = slugs.iter().map(|slug| slug.to_string()).collect();
    let collected = collect_repositories(github, github, &["your-org".into()], &slugs, &run, &mut |said: &str| warnings.push(said.to_string())).unwrap();
    (collected, evidence, warnings)
}
