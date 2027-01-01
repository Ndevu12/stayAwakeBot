//! Collects the evidence about GitHub accounts into an evidence folder: each repository's push log, a
//! bundle of its mirror after recovery, what recovery found, and a manifest of every file.

mod evidence_files;
mod github;
mod recovery;
mod repository;
mod verification;

use std::path::Path;

use saw_git::branch_deletion::BranchTip;
use saw_git::remote::GitRunner;
use saw_model::documents::evidence_manifest::{CollectRecord, EvidenceManifest, MANIFEST_FILE, UnlistedAccount};
use saw_platform::network::github::repositories::Account;
use saw_utils::data_value::Value;

pub use evidence_files::file_digest;
pub use github::GithubActivity;
pub use repository::safe_name;
pub use verification::{EvidenceRefusal, VerifiedEvidence, verify_evidence};

/// Reads what GitHub says about an account's repositories and what was pushed to them.
pub trait ActivitySource {
    /// Lists an account's repositories as `owner/name`.
    fn repositories(&self, account: Account<'_>) -> Result<Vec<String>, String>;
    /// Gives a repository's activity events as GitHub wrote them, every page.
    fn activity(&self, slug: &str) -> Result<Vec<Value>, String>;
}

/// Copies a GitHub repository and fetches into the copy the commits its push log names.
pub trait RepositoryCopier {
    /// Clones a repository to a bare mirror in a folder of a saw run. Tells whether it succeeded.
    fn mirror(&self, slug: &str, destination: &Path) -> bool;
    /// Lists the repository's branches on GitHub with their commits, none when GitHub was not reached.
    fn branches(&self, slug: &str) -> Option<Vec<BranchTip>>;
    /// Fetches the named commits into a mirror, each one GitHub still serves.
    fn fetch_commits(&self, slug: &str, mirror: &Path, commits: &[String]);
    /// Gives what runs git on a mirror.
    fn runner(&self) -> &dyn GitRunner;
}

/// One collection: the saw version and time it records, the evidence folder it writes, and the saw
/// run folder its mirrors go in.
pub struct CollectRun<'a> {
    pub saw_version: &'a str,
    pub collected_at: &'a str,
    pub evidence: &'a Path,
    pub mirrors: &'a Path,
}

/// What a collection wrote: the manifest, each repository's record, and each account whose
/// repositories could not be listed, with why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Collected {
    pub manifest: EvidenceManifest,
    pub repositories: Vec<(String, CollectRecord)>,
    pub unlisted_accounts: Vec<(String, String)>,
}

/// Collects every repository of the accounts, listed by the source, and each named repository, each
/// once, into the evidence folder.
pub fn collect_accounts(source: &dyn ActivitySource, copier: &dyn RepositoryCopier, accounts: &[Account<'_>], named_repositories: &[String], run: &CollectRun<'_>, warn: &mut dyn FnMut(&str)) -> Result<Collected, String> {
    let mut slugs = Vec::new();
    let mut unlisted_accounts = Vec::new();
    let accounts: Vec<Account<'_>> = accounts.iter().copied().filter(|account| repository::safe_name(account_name(*account)) || {
        warn(&format!("{} was not collected: it is not a GitHub account name", account_name(*account)));
        false
    }).collect();
    for account in &accounts {
        match source.repositories(*account) {
            Ok(listed) => slugs.extend(listed),
            Err(why) => {
                warn(&format!("the repositories of {} could not be listed: {why}", account_name(*account)));
                unlisted_accounts.push((account_name(*account).to_string(), why));
            }
        }
    }
    slugs.extend(named_repositories.iter().cloned());
    let mut seen = std::collections::HashSet::new();
    slugs.retain(|slug| seen.insert(slug.to_ascii_lowercase()));
    let mut names: Vec<String> = accounts.iter().map(|account| account_name(*account).to_string()).collect();
    for owner in named_repositories.iter().filter_map(|slug| slug.split_once('/').map(|(owner, _)| owner)).filter(|owner| repository::safe_name(owner)) {
        if !names.iter().any(|name| name.eq_ignore_ascii_case(owner)) {
            names.push(owner.to_string());
        }
    }
    let unlisted = unlisted_accounts.into_iter().map(|(account, reason)| UnlistedAccount { account: account.to_ascii_lowercase(), reason }).collect();
    collected_into(source, copier, &names, &slugs, run, unlisted, warn)
}

/// Collects the named repositories into the evidence folder and writes its manifest.
pub fn collect_repositories(source: &dyn ActivitySource, copier: &dyn RepositoryCopier, accounts: &[String], slugs: &[String], run: &CollectRun<'_>, warn: &mut dyn FnMut(&str)) -> Result<Collected, String> {
    collected_into(source, copier, accounts, slugs, run, Vec::new(), warn)
}

/// Collects the repositories, each account's folder in lowercase, and writes a manifest naming the
/// accounts whose repositories could not be listed.
fn collected_into(source: &dyn ActivitySource, copier: &dyn RepositoryCopier, accounts: &[String], slugs: &[String], run: &CollectRun<'_>, unlisted: Vec<UnlistedAccount>, warn: &mut dyn FnMut(&str)) -> Result<Collected, String> {
    let mut accounts: Vec<String> = accounts.iter().filter(|account| repository::safe_name(account)).map(|account| account.to_ascii_lowercase()).collect();
    let mut seen = std::collections::HashSet::new();
    accounts.retain(|account| seen.insert(account.clone()));
    evidence_files::make_folder(run.evidence)?;
    for account in &accounts {
        evidence_files::make_folder(&run.evidence.join(account))?;
    }
    let mut files = Vec::new();
    let mut repositories = Vec::new();
    for slug in slugs {
        let Some(record) = repository::collect_repository(source, copier, slug, run, &mut files, warn) else { continue };
        if let Some(failure) = &record.failure {
            warn(&format!("{slug} was not fully collected: {failure}"));
        }
        repositories.push((slug.clone(), record));
    }
    files.sort_by(|one, other| one.path.cmp(&other.path));
    let unlisted_accounts = unlisted.iter().map(|unlisted| (unlisted.account.clone(), unlisted.reason.clone())).collect();
    let manifest = EvidenceManifest { saw_version: run.saw_version.into(), collected_at: run.collected_at.into(), accounts, unlisted_accounts: unlisted, files };
    evidence_files::write_document(&run.evidence.join(MANIFEST_FILE), &manifest)?;
    Ok(Collected { manifest, repositories, unlisted_accounts })
}

/// Gives an account's name.
fn account_name(account: Account<'_>) -> &str {
    match account {
        Account::User(name) | Account::Organization(name) => name,
    }
}
