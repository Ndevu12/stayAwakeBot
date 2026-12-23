//! The GitHub repositories a `saw fix` or `saw discard` sweep acts on, in main's order: each slug the line
//! names checked, the accounts listed, the sign-in checked for fix pull requests, then the repositories.

use std::io::{self, Write};
use std::path::Path;

use saw_act::pull_request::open_fix_pull_requests_refusal;
use saw_engine::policy::GithubAccounts;
use saw_git::remote::{GitRunner, GithubCloner, GithubToken};
use saw_platform::env::Environment;
use saw_platform::network::Fetch;
use saw_platform::network::github::sign_in::SignIn;
use saw_platform::network::github::slug::invalid_slugs;
use saw_platform::sandbox::scratch::Scratch;
use saw_ui::live_output::show_spinner_while;
use saw_utils::data_value::{Shared, Value};

use super::fix::repository_token;
use super::remote_targets::{NamedOnLine, Resolved, resolved_repositories};

/// How many commits of each repository a sweep clones.
const CLONE_DEPTH: i64 = 50;

/// What main says when a sweep resolves no repository.
pub const NONE_RESOLVED: &str = "No GitHub repositories resolved. Name targets with `--user U` / `--org O` / `owner/repo`, set `targets.github` in the config, or authenticate (`gh auth login` or GH_SECURITY_TOKEN) to act on your own repos.";

/// What a sweep reaches GitHub with: the API, what runs git, a folder of the run, the environment, the accounts the config names and the sign-in.
pub struct SweepReach<'a> {
    pub fetch: Fetch<'a>,
    pub git: &'a dyn GitRunner,
    pub scratch: &'a Scratch,
    pub environment: &'a Environment,
    pub accounts: &'a GithubAccounts,
    pub sign_in: SignIn,
}

/// The repositories a sweep acts on, with the token and where it came from.
pub struct SweepTargets {
    pub slugs: Vec<String>,
    /// Whether every listing the repositories come from was read to its end.
    pub complete: bool,
    pub token: Option<String>,
    pub source: Option<String>,
}

impl SweepReach<'_> {
    /// Resolve the repositories the line, the config or the sign-in names, checked the way main checks them.
    /// None when the sweep stops first, having said why.
    pub fn targets(&self, named: &NamedOnLine<'_>, err: &mut dyn Write) -> io::Result<Option<SweepTargets>> {
        self.targets_checked(named, err, &|token| open_fix_pull_requests_refusal(self.fetch, token, self.environment))
    }

    /// Resolve the repositories as `targets` does, `refusal` saying why the sign-in may not do the sweep's work.
    pub fn targets_checked(&self, named: &NamedOnLine<'_>, err: &mut dyn Write, refusal: &dyn Fn(Option<&str>) -> Option<String>) -> io::Result<Option<SweepTargets>> {
        let invalid = invalid_slugs(named.slugs);
        if !invalid.is_empty() {
            let listed = Value::List(Shared::filled(invalid.into_iter().map(Value::Text).collect())).repr_text();
            writeln!(err, "error: --remote targets must be owner/repo slugs; got {listed}")?;
            return Ok(None);
        }
        for line in &self.sign_in.reported {
            writeln!(err, "{line}")?;
        }
        let Resolved { slugs, complete } = resolved_repositories(named, self.accounts, &self.sign_in, self.fetch, err)?;
        let token = self.sign_in.token.clone();
        if let Some(refusal) = refusal(token.as_deref()) {
            writeln!(err, "{refusal}")?;
            return Ok(None);
        }
        if slugs.is_empty() && complete {
            writeln!(err, "{NONE_RESOLVED}")?;
        }
        Ok(Some(SweepTargets { slugs, complete, token, source: self.sign_in.source.map(|source| source.as_str().to_string()) }))
    }

    /// Give the token that acts on one repository, or why none does.
    pub fn acting_token(&self, targets: &SweepTargets, slug: &str) -> (Option<String>, Option<String>) {
        repository_token(targets.token.as_deref(), targets.source.as_deref(), Some(slug), self.environment)
    }

    /// Make the cloner that reaches one repository with its token.
    pub fn cloner(&self, token: Option<&str>) -> GithubCloner<'_> {
        GithubCloner::new(self.git, token.map(|token| GithubToken::new(token.to_string())))
    }
}

/// Clone one repository into a folder of the run and act on the clone, the folder released after. Gives none when the clone failed.
pub fn in_a_clone<T>(slug: &str, token: Option<&str>, git: &dyn GitRunner, scratch: &Scratch, spin: bool, act: impl FnOnce(&Path) -> T) -> Option<T> {
    let folder = scratch.new_dir("a clone", None).ok()?;
    let clone = folder.join("repo");
    let cloner = GithubCloner::new(git, token.map(|token| GithubToken::new(token.to_string())));
    let cloned = show_spinner_while(&format!("cloning {slug}…"), &mut io::stderr(), spin, || cloner.clone_into(slug, CLONE_DEPTH, &clone));
    let acted = cloned.then(|| act(&clone));
    let why = scratch.release_path(&folder);
    if !why.is_empty() {
        eprintln!("saw: left behind the clone at {}: {why}", folder.display());
    }
    acted
}

/// Write "repository" or "repositories" for a count.
pub fn repositories_word(count: usize) -> &'static str {
    if count == 1 { "repository" } else { "repositories" }
}
