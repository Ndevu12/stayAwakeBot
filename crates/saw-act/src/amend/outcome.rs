//! One repository's `saw fix amend`, as structure: the checks before its history is read, the rewrite, its delivery, and the operator's checkout cleaned as `saw fix` cleans it.

use std::cell::RefCell;
use std::path::Path;

use saw_git::history::GitHistory;
use saw_git::history::reads::HistoryReads;
use saw_model::fix_report::amend_outcome::{AmendOutcome, Reason, refused};
use saw_model::fix_report::cause::Cause;

use saw_git::remote::{GithubCloner, GithubToken, remote_head};
use saw_git::write::amend::is_dirty;
use saw_platform::network::github::pulls::authenticated_user;
use saw_platform::network::github::signing_keys::signing_keys_on_github;
use saw_detect::signatures::{Signature, Signatures};
use saw_git::Git;
use saw_platform::env::Environment;
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::data_value::Value as DataValue;

use crate::fix::FolderScan;
use crate::fix::arrival_questions::Asking;

use super::branch_delivery::PushFrom;
use super::gates::{GithubReach, first_failed_gate};
use super::history::{CommittedFiles, Placing, VersionScan};
use super::rewrite::{Found, RewriteGithub, RewriteRun, Rewritten, deliver, rewrite_history};
use super::still_committed::still_committed;
use crate::fix::{Checkout, FixParts, checkout_clauses, checkout_of, clean_operator_checkout};
use crate::remediation::installed::lockfile_stays;
use crate::remediation::linked_folders::LinkedFolders;
use crate::remediation::live::{CheckoutChoices, InfectedBehindLinks};

/// What an amend reads beyond a fix's parts: the signatures, how stored versions and committed files are scanned, and where the operator's own git config lives.
pub struct AmendReads<'a> {
    pub signatures: &'a Signatures,
    pub versions: &'a dyn VersionScan,
    pub committed: &'a dyn CommittedFiles,
    pub operator_context: Option<&'a Path>,
}

#[allow(clippy::too_many_arguments)]
/// Replace a repository's past commits that carry a payload, force-update its branches and clean the operator's own checkout as `saw fix` does.
pub fn amend_repository(parts: &FixParts<'_>, repo: &Path, display: &str, token: Option<&str>, github: &GithubReach<'_>, reads: &AmendReads<'_>, operator_checkout: bool, ask: bool) -> AmendOutcome {
    if !GitHistory::new(repo, parts.git, None, parts.scratch).is_git_repo() {
        return refused(display, Reason::bare(Cause::NotAGitRepository), "", Vec::new());
    }
    let every: Vec<Signature> = reads.signatures.every_signature().into_iter().cloned().collect();
    let placing = Placing { signatures: &every, gitignore_markers: parts.markers, judge: parts.judge };
    let target = AmendRepository {
        git: parts.git,
        scratch: parts.scratch,
        repo,
        display,
        token,
        environment: parts.environment,
        github,
        placing: &placing,
        versions: reads.versions,
        committed: reads.committed,
        operator_context: reads.operator_context,
        operator_checkout,
    };
    let mut found = Found::default();
    let infected_behind_links = RefCell::new(InfectedBehindLinks::default());
    let scan = || {
        let mut scan = parts.reads.folder(repo, &repo.display().to_string());
        infected_behind_links.replace(InfectedBehindLinks::among(repo, &scan.findings, parts.judge));
        let (behind, stored) = (LinkedFolders::behind_findings(repo, &scan.findings), LinkedFolders::in_checkout(parts.git, repo, &scan.findings));
        scan.findings.retain(|finding| !behind.leads_to_an_accepted_file(finding, parts.judge) || stored.leads_to_an_accepted_file(finding, parts.judge));
        scan
    };
    let outcome = amend_history(&target, &scan, if ask { parts.resolver } else { None }, &mut found);
    if !operator_checkout {
        return outcome;
    }
    let (clauses, settled) = cleaned_checkout(parts, repo, found.confirmed, infected_behind_links.take());
    outcome.with_checkout(clauses, settled)
}

/// One repository an amend acts on: where it is, how it is shown, judged and reached, and whether it is the operator's own checkout.
pub struct AmendRepository<'a> {
    pub git: &'a Git,
    pub scratch: &'a Scratch,
    pub repo: &'a Path,
    pub display: &'a str,
    pub token: Option<&'a str>,
    pub environment: &'a Environment,
    pub github: &'a GithubReach<'a>,
    pub placing: &'a Placing<'a>,
    pub versions: &'a dyn VersionScan,
    pub committed: &'a dyn CommittedFiles,
    pub operator_context: Option<&'a Path>,
    pub operator_checkout: bool,
}

/// Give the signed-in account's id and login.
fn account_fields(user: &DataValue) -> serde_json::Value {
    let mut fields = serde_json::Map::new();
    match user.get("id") {
        Some(DataValue::Integer(id)) => {
            fields.insert("id".into(), id.into());
        }
        Some(DataValue::UnboundedInteger(id)) => {
            fields.extend(id.to_i64().map(|id| ("id".to_string(), id.into())));
        }
        _ => {}
    }
    if let Some(login) = user.get("login").and_then(|login| login.as_text().map(str::to_string)) {
        fields.insert("login".into(), login.into());
    }
    serde_json::Value::Object(fields)
}

/// Check a repository, rewrite the history `scan` confirms a payload in and deliver it, in main's order.
pub fn amend_history(target: &AmendRepository<'_>, scan: &dyn Fn() -> FolderScan, resolver: Option<Asking<'_>>, found: &mut Found) -> AmendOutcome {
    let (git, scratch, repo, display, token, github) = (target.git, target.scratch, target.repo, target.display, target.token, target.github);
    if !target.operator_checkout && is_dirty(git, scratch, repo) {
        return refused(display, Reason::bare(Cause::WorkingTreeNotClean), "", Vec::new());
    }
    let slug = match first_failed_gate(git, scratch, repo, token, github) {
        Ok(slug) => slug,
        Err((cause, detail)) => return refused(display, Reason::with(cause, &detail, ""), "", Vec::new()),
    };
    let scan = scan();
    let cloner = GithubCloner::new(git, token.map(|token| GithubToken::new(token.to_string())));
    let signing_keys = || signing_keys_on_github(github.fetch, token);
    let account = || authenticated_user(github.fetch, token).ok().map(|user| account_fields(&user));
    let head_on_remote = |branch: &str| remote_head(&cloner, &slug, branch);
    let rewrite_github = RewriteGithub { signing_keys: &signing_keys, account: &account, remote_head: &head_on_remote };
    let run = RewriteRun {
        git,
        scratch,
        repo,
        display,
        slug: &slug,
        token,
        environment: target.environment,
        placing: target.placing,
        versions: target.versions,
        committed: target.committed,
        github: &rewrite_github,
        operator_context: target.operator_context,
        keep_operator_changes: target.operator_checkout,
    };
    match rewrite_history(&run, &scan, resolver, found) {
        Rewritten::Refused(refusal) => refusal,
        Rewritten::Ready(ready) => {
            let from = PushFrom { git, scratch, repo, slug: &slug, token, cloner: &cloner, fetch: github.fetch, pusher: None };
            deliver(&from, target.environment, display, *ready)
        }
    }
}

/// Clean the operator's checkout as `saw fix` does, giving the clauses that say what it did and whether it ended clean.
fn cleaned_checkout(parts: &FixParts<'_>, repo: &Path, base_confirmed: bool, infected_behind_links: InfectedBehindLinks) -> (Vec<String>, bool) {
    let remove_lockfiles = !lockfile_stays(parts.environment);
    let choices = CheckoutChoices { keep: parts.keep, lockfile_roots: &[], base_confirmed, remove_lockfiles, choose_dependencies: None };
    let mut checkout = clean_operator_checkout(parts, repo, &choices);
    let left = infected_behind_links.left(repo).into_iter().filter(|left| !checkout.removed.left_behind.contains(left)).collect::<Vec<_>>();
    checkout.removed.left_behind.extend(left);
    let still_committed = still_committed(parts.git, repo, checkout.linked.clone().and(&checkout.confirmed_behind_links), parts.judge);
    let (state, detail) = checkout_of(&checkout);
    let settled = matches!(state, Checkout::Clean | Checkout::Cleaned) && still_committed.is_empty();
    (checkout_clauses(state, &detail).into_iter().chain(still_committed).collect(), settled)
}
