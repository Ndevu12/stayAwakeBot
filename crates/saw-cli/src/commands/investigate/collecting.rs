//! Collects the evidence of the accounts named on the command line from GitHub: each repository
//! copied whole, with its push log.

use std::io::{self, Write};
use std::path::Path;

use saw_domains::investigate::collect::{CollectRun, GithubActivity, collect_accounts};
use saw_engine::scan::ScanSession;
use saw_git::remote::{GithubCloner, GithubToken};
use saw_model::release::RELEASE;
use saw_platform::env::process_environment;
use saw_platform::network::github::repositories::Account;
use saw_platform::network::{self, Request};

use crate::commands::fix::FixRun;
use crate::commands::scan::github_sign_in;

/// The accounts named on the command line.
pub struct NamedAccounts<'a> {
    pub users: &'a [String],
    pub orgs: &'a [String],
}

impl NamedAccounts<'_> {
    /// Whether no account is named.
    pub fn is_empty(&self) -> bool {
        self.users.is_empty() && self.orgs.is_empty()
    }
}

/// Copy the named accounts' repositories and push logs into the evidence folder, naming on the error
/// stream each account whose repositories could not be listed.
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
    let collected = collect_accounts(&source, &copier, &accounts, &run, &mut |line| warnings.push(line.to_string()));
    for line in &warnings {
        writeln!(err, "{line}")?;
    }
    let collected = match collected {
        Ok(collected) => collected,
        Err(why) => return Ok(Err(why)),
    };
    for (account, why) in &collected.unlisted_accounts {
        writeln!(err, "The repositories of {account} could not be listed, and none of them is in the evidence: {why}")?;
    }
    Ok(Ok(()))
}
