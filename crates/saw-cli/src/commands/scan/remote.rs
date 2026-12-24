//! Scans the GitHub repositories a `saw scan --remote` run resolves: each slug checked, the sign-in
//! found, the accounts listed, then each repository cloned and scanned while the run tells its progress.

use std::io::{self, Write};

use saw_engine::policy::{JudgedRepository, Policy};
use saw_engine::scan::{ScanSession, deadline_before_targets, unscanned};
use saw_platform::network::github::slug::invalid_slugs;
use saw_utils::data_value::{Shared, Value};

use super::local::Scanned;
use super::progress::{RunProgress, remote_scans_told};
use crate::commands::remote_sweep::NONE_RESOLVED;
use crate::commands::remote_targets::{LIST_NAME, NamedOnLine, Resolved, remote_scope, resolved_repositories, slugs_of};
use super::run::{REFUSED, ScanRun};
use crate::arguments::Parsed;
use crate::commands::config_left_out::say_config_left_out;


pub(super) const NO_REMOTE_BRANCHES: &str = "error: --branches reads the branches of a repository on this machine. Clone it and scan the clone.";
pub(super) const NO_BRANCHES_BESIDE_A_BASE: &str = "error: --base says what the files checked out bring, and --branches judges every branch. Give one of them.";
/// What main refuses a remote run that reads history with.
pub(super) const NO_REMOTE_BASE: &str = "error: --base compares a repository on this machine. Clone it with its history and scan the clone.";
pub(super) const NO_REMOTE_HISTORY: &str = "error: --history reads a full local repository; a remote target is fetched shallow, so its history is not there to read. Clone it and scan the clone.";

/// What the report says of a list of repositories that ended early.
const LIST_UNSCANNED: &str = "ended early, and repositories may be missing from this run. Check the names you gave, your connection and your sign-in, then run this again";

/// Tell whether a line asks for a remote scan: `--remote`, or a GitHub user or organization named.
pub(super) fn remote_asked(parsed: &Parsed) -> bool {
    parsed.flag("remote") || !parsed.list("user").is_empty() || !parsed.list("org").is_empty()
}

/// Check the slugs a line names, find the sign-in, list the accounts, and clone and scan each
/// repository, giving the results or the status of a run that stopped first.
pub(super) fn remote_results(parsed: &Parsed, needs: &ScanRun, session: &ScanSession, policy: &Policy, progress: &RunProgress<'_, '_, '_>, err: &mut dyn Write) -> io::Result<Scanned> {
    let slugs = slugs_of(parsed.paths("paths").iter().chain(parsed.paths("extra_paths")));
    let invalid = invalid_slugs(&slugs);
    if !invalid.is_empty() {
        let listed = Value::List(Shared::filled(invalid.into_iter().map(Value::Text).collect())).repr_text();
        writeln!(err, "error: --remote targets must be owner/repo slugs; got {listed}")?;
        return Ok(Scanned::Stopped(REFUSED));
    }
    let sign_in = (needs.sign_in)();
    for line in &sign_in.reported {
        writeln!(err, "{line}")?;
    }
    let named = NamedOnLine { slugs: &slugs, users: parsed.list("user"), orgs: parsed.list("org") };
    let Resolved { slugs: resolved, complete } = resolved_repositories(&named, policy.github_accounts(), &sign_in, needs.transport, err)?;
    let unlisted = (!complete).then(|| unscanned(LIST_NAME.into(), LIST_UNSCANNED.to_string()));
    if resolved.is_empty() {
        if let Some(unlisted) = unlisted {
            return Ok(Scanned::Results(vec![unlisted]));
        }
        writeln!(err, "{NONE_RESOLVED}")?;
        return Ok(Scanned::Results(Vec::new()));
    }
    if !progress.events.enabled() {
        let via = sign_in.source.map_or("anonymous", |source| source.as_str());
        let kind = if resolved.len() == 1 { "repository" } else { "repositories" };
        writeln!(err, "Scanning {} GitHub {kind} ({}, via {via}).", resolved.len(), remote_scope(&named, policy.github_accounts()))?;
    }
    if session.deadline_passed() {
        return Ok(Scanned::Results(vec![deadline_before_targets(&[])]));
    }
    say_config_left_out(&policy.bytes().recorded_files(), resolved.iter().map(|slug| JudgedRepository::OnGithub(slug)), session.git(), &session.home(), err)?;
    let scans = remote_scans_told(session, policy, parsed.flag("json"), &resolved, sign_in.token, progress, err)?;
    for warning in scans.iter().flat_map(|scan| scan.warnings.iter().cloned()).chain(session.warnings()) {
        writeln!(err, "{warning}")?;
    }
    Ok(Scanned::Results(scans.into_iter().map(|scan| scan.result).chain(unlisted).collect()))
}
