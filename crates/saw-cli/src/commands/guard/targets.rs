//! Finds what a `saw guard check` or `drift` run acts on: its policy, the local repositories under
//! the paths it names, or the GitHub repositories it names, and the sign-in it acts with.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use saw_domains::host::mechanism::git_hooks::{hook_install_record, recorded_hook_install};
use saw_engine::planner::{no_repository_in, LocalPlanner};
use saw_engine::policy::{resolve, Policy, PolicyRequest, ScanOptions, Switches};
use saw_git::{Folders, Git};
use saw_platform::network::github::sign_in::{SignIn, TokenSource};
use saw_platform::network::github::slug::invalid_slugs;
use saw_platform::sandbox::paths::expand_user;
use saw_platform::sandbox::Sandbox;
use saw_utils::data_value::{Shared, Value};

use super::run::{GuardRun, NOT_PORTED, REFUSED};
use super::sweep::SweepStreams;
use crate::arguments::Parsed;

/// What main says when a remote run names no repository.
pub(super) const NONE_RESOLVED: &str = "No GitHub repositories resolved. Name targets with `--user U` / `--org O` / `owner/repo`, set `targets.github` in the config, or authenticate (`gh auth login` or GH_SECURITY_TOKEN) to act on your own repos.";

/// What a run acts on, or why it stops before acting.
pub(super) enum Targets {
    /// Local repositories, each with the name a line shows it by.
    Local(Vec<PathBuf>, Vec<String>),
    /// GitHub repositories by `owner/name`.
    Remote(Vec<String>),
    /// Nothing to act on, with the message already written.
    Nothing,
    /// The run stops with a status.
    Stopped(u8),
}

/// The git a run asks about folders, and the sandbox its folders live in.
pub(super) struct Asking {
    _sandbox: Sandbox,
    pub git: Git,
}

/// Open the git a run asks about folders with, its hooks and folder empty.
pub(super) fn asking(needs: &GuardRun<'_>) -> io::Result<Asking> {
    let sandbox = Sandbox::new(needs.environment.clone());
    let scratch = sandbox.scratch();
    let neutral = scratch.new_dir("git neutral", None)?.join("dir");
    std::fs::create_dir_all(&neutral)?;
    let folders = Folders { empty_hooks: scratch.new_dir("git hooks", None)?, neutral };
    let git = Git::new(folders, sandbox.env().os_variables().clone());
    Ok(Asking { _sandbox: sandbox, git })
}

/// Tell whether a line asks for GitHub repositories.
pub(super) fn remote_asked(parsed: &Parsed) -> bool {
    parsed.flag("remote") || !parsed.list("user").is_empty() || !parsed.list("org").is_empty() || parsed.text("repo").is_some()
}

/// Resolve the run's policy and write its notices to the error stream, giving none for a refusal.
pub(super) fn policy_of(parsed: &Parsed, needs: &GuardRun<'_>, err: &mut dyn Write) -> io::Result<Option<Policy>> {
    let working_folder = std::env::current_dir()?;
    let installed_with = recorded_hook_install(&hook_install_record(needs.environment)).and_then(|install| install.config).map(PathBuf::from);
    let resolution = resolve(&PolicyRequest {
        named_config: parsed.text("config").map(Path::new),
        installed_with: installed_with.as_deref(),
        working_folder: &working_folder,
        acts_on: "the current repository",
        switches: Switches::default(),
    });
    for notice in &resolution.notices {
        writeln!(err, "{notice}")?;
    }
    Ok(resolution.policy)
}

/// Show a repository's path with the home folder written `~`.
pub(super) fn shown_path(repo: &Path, home: &Path) -> String {
    let home = expand_user("~", home).to_string_lossy().into_owned();
    repo.to_string_lossy().replace(&home, "~")
}

/// Find the local repositories under the paths the line or the config names, else the one holding
/// the working folder, and say when there is none.
pub(super) fn local_targets(parsed: &Parsed, needs: &GuardRun<'_>, policy: &Policy, git: &Git, command: &str, streams: &mut SweepStreams<'_>) -> io::Result<Targets> {
    let home = needs.environment.home();
    let planner = LocalPlanner::new(git, None, home.clone(), &ScanOptions::default());
    let mut patterns: Vec<String> = parsed.list("targets").iter().chain(parsed.list("extra_paths")).cloned().collect();
    if patterns.is_empty() {
        patterns = match policy.configured_local_targets() {
            Ok(configured) => configured.to_vec(),
            Err(unusable) => {
                writeln!(streams.errors(), "{unusable}")?;
                return Ok(Targets::Stopped(REFUSED));
            }
        };
    }
    if patterns.is_empty() {
        patterns = vec![planner.enclosing_repo_root(&std::env::current_dir()?).to_string_lossy().into_owned()];
    }
    let repos = planner.discover_local_repos(&patterns).repositories;
    if repos.is_empty() {
        writeln!(streams.report, "{}", no_repository_in(&patterns, &home, "checked", &format!("saw guard {command}")))?;
        return Ok(Targets::Nothing);
    }
    let labels = repos.iter().map(|repo| shown_path(repo, &home)).collect();
    Ok(Targets::Local(repos, labels))
}

/// Check the slugs a remote line names and say which listings this build does not make yet,
/// giving the repositories sorted and once each.
pub(super) fn remote_targets(parsed: &Parsed, policy: &Policy, sign_in: &SignIn, command: &str, streams: &mut SweepStreams<'_>) -> io::Result<Targets> {
    let mut slugs: Vec<String> = parsed.list("targets").iter().chain(parsed.list("extra_paths")).cloned().collect();
    slugs.extend(parsed.text("repo").map(String::from));
    if let Some(option) = [("user", "--user"), ("org", "--org")].iter().find(|(stored, _)| !parsed.list(stored).is_empty()).map(|(_, written)| written) {
        writeln!(streams.errors(), "saw guard {command}: {option} is not yet available in this build")?;
        return Ok(Targets::Stopped(NOT_PORTED));
    }
    if slugs.is_empty() {
        if sign_in.token.is_some() || policy.names_github_accounts() {
            writeln!(streams.errors(), "saw guard {command}: --remote is not yet available in this build")?;
            return Ok(Targets::Stopped(NOT_PORTED));
        }
        writeln!(streams.report, "{NONE_RESOLVED}")?;
        return Ok(Targets::Nothing);
    }
    slugs.sort();
    slugs.dedup();
    Ok(Targets::Remote(slugs))
}

/// Refuse slugs that are not `owner/name` and write the refusal, giving true for all valid.
pub(super) fn slugs_valid(parsed: &Parsed, report: &mut dyn Write) -> io::Result<bool> {
    let mut slugs: Vec<String> = parsed.list("targets").iter().chain(parsed.list("extra_paths")).cloned().collect();
    slugs.extend(parsed.text("repo").map(String::from));
    let invalid = invalid_slugs(&slugs);
    if invalid.is_empty() {
        return Ok(true);
    }
    let listed = Value::List(Shared::filled(invalid.into_iter().map(Value::Text).collect())).repr_text();
    writeln!(report, "error: --remote targets must be owner/repo slugs; got {listed}")?;
    Ok(false)
}

/// Find the sign-in, writing what finding it reported to the error stream.
pub(super) fn signed_in(needs: &GuardRun<'_>, err: &mut dyn Write) -> io::Result<SignIn> {
    let sign_in = (needs.sign_in)();
    for line in &sign_in.reported {
        writeln!(err, "{line}")?;
    }
    Ok(sign_in)
}

/// Refuse a sign-in through a GitHub App on a run that needs each repository's own installation
/// token, giving true for a refusal.
pub(super) fn app_refused(sign_in: &SignIn, command: &str, err: &mut dyn Write) -> io::Result<bool> {
    if sign_in.source != Some(TokenSource::GithubApp) {
        return Ok(false);
    }
    writeln!(err, "saw guard {command}: acting through a GitHub App installation is not yet available in this build")?;
    Ok(true)
}
