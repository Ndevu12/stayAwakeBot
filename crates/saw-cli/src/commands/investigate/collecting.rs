//! Collects the evidence of the accounts named on the command line from GitHub: each repository
//! copied whole, with its push log.

use std::io::{self, Write};
use std::path::Path;

use saw_domains::investigate::collect::{CollectRun, GithubActivity, collect_accounts, safe_name};
use saw_engine::scan::ScanSession;
use saw_git::remote::{GithubCloner, GithubToken};
use saw_model::release::RELEASE;
use saw_platform::env::process_environment;
use saw_platform::network::github::repositories::Account;
use saw_platform::network::{self, Request};

use super::run::said;
use crate::commands::fix::FixRun;
use crate::commands::scan::github_sign_in;

/// The accounts and repositories named on the command line.
pub struct NamedAccounts<'a> {
    pub users: &'a [String],
    pub orgs: &'a [String],
    pub repositories: &'a [String],
}

impl NamedAccounts<'_> {
    /// Whether no account and no repository is named.
    pub fn is_empty(&self) -> bool {
        self.users.is_empty() && self.orgs.is_empty() && self.repositories.is_empty()
    }

    /// Give the first named repository that is not written as OWNER/NAME in names GitHub allows.
    pub fn malformed_repository(&self) -> Option<&str> {
        let well_formed = |slug: &str| slug.split_once('/').is_some_and(|(owner, name)| safe_name(owner) && safe_name(name));
        self.repositories.iter().map(String::as_str).find(|slug| !well_formed(slug))
    }
}

/// Copy the named accounts' repositories and the named repositories, with their push logs, into the
/// evidence folder, naming on the error stream what could not be collected.
pub fn collected(needs: &FixRun<'_>, session: &ScanSession, named: &NamedAccounts<'_>, evidence: &Path, collected_at: &str, err: &mut dyn Write) -> io::Result<Result<(), String>> {
    let entries = process_environment();
    let transport = |request: &Request| network::fetch(request, &entries);
    let sign_in = github_sign_in(needs.environment, &transport, needs.now);
    let token = sign_in.token.as_deref().filter(|token| !token.is_empty());
    let source = GithubActivity { fetch: &transport, token };
    let copier = GithubCloner::new(session.git(), token.map(|token| GithubToken::new(token.to_string())));
    let mirrors = session.scratch().new_dir_off_memory("the repository copies", &[])?;
    let accounts: Vec<Account<'_>> = named.users.iter().map(|user| Account::User(user)).chain(named.orgs.iter().map(|org| Account::Organization(org))).collect();
    let run = CollectRun { saw_version: RELEASE, collected_at, evidence, mirrors: &mirrors };
    let mut warnings = Vec::new();
    let collected = collect_accounts(&source, &copier, &accounts, named.repositories, &run, &mut |line| warnings.push(line.to_string()));
    for line in &warnings {
        said(err, line)?;
    }
    Ok(collected.map(|_| ()))
}
