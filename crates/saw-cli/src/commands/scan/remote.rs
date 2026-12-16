//! Scans the GitHub repositories a `saw scan --remote` run names: each slug checked,
//! the sign-in found, then each repository cloned and scanned while the run tells its progress.

use std::collections::BTreeSet;
use std::io::{self, Write};

use saw_engine::policy::Policy;
use saw_engine::scan::{ScanSession, deadline_before_targets};
use saw_platform::network::github::slug::invalid_slugs;
use saw_utils::data_value::{Shared, Value};

use super::local::Scanned;
use super::progress::{RunProgress, remote_scans_told};
use super::run::{NOT_PORTED, REFUSED, ScanRun};
use crate::arguments::Parsed;

/// What main says when a remote run resolves no repository.
const NONE_RESOLVED: &str = "No GitHub repositories resolved. Name targets with `--user U` / `--org O` / `owner/repo`, set `targets.github` in the config, or authenticate (`gh auth login` or GH_SECURITY_TOKEN) to act on your own repos.";

/// What main refuses a remote run that reads history with.
pub(super) const NO_REMOTE_HISTORY: &str = "error: --history reads a full local repository; a remote target is fetched shallow, so its history is not there to read. Clone it and scan the clone.";

/// The refusal of a remote run that would list repositories, which this build does not do yet.
const LISTING_NOT_PORTED: &str = "saw scan: --remote is not yet available in this build";

/// Tell whether a line asks for a remote scan: `--remote`, or a GitHub user or organization named.
pub(super) fn remote_asked(parsed: &Parsed) -> bool {
    parsed.flag("remote") || !parsed.list("user").is_empty() || !parsed.list("org").is_empty()
}

/// Check the slugs a line names, find the sign-in, and clone and scan each repository, giving the
/// results or the status of a run that stopped first.
pub(super) fn remote_results(parsed: &Parsed, needs: &ScanRun, session: &ScanSession, policy: &Policy, progress: &RunProgress<'_, '_, '_>, err: &mut dyn Write) -> io::Result<Scanned> {
    let slugs: Vec<String> = parsed.list("paths").iter().chain(parsed.list("extra_paths")).cloned().collect();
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
    if slugs.is_empty() {
        if sign_in.token.is_some() || policy.names_github_accounts() {
            writeln!(err, "{LISTING_NOT_PORTED}")?;
            return Ok(Scanned::Stopped(NOT_PORTED));
        }
        writeln!(err, "{NONE_RESOLVED}")?;
        return Ok(Scanned::Results(Vec::new()));
    }
    let resolved: Vec<String> = slugs.iter().cloned().collect::<BTreeSet<String>>().into_iter().collect();
    if !progress.events.enabled() {
        let via = sign_in.source.map_or("anonymous", |source| source.as_str());
        let kind = if resolved.len() == 1 { "repository" } else { "repositories" };
        writeln!(err, "Scanning {} GitHub {kind} ({} named repo(s), via {via}).", resolved.len(), slugs.len())?;
    }
    if session.deadline_passed() {
        return Ok(Scanned::Results(vec![deadline_before_targets(&[])]));
    }
    let scans = remote_scans_told(session, policy, parsed.flag("json"), &resolved, sign_in.token, progress, err)?;
    for warning in scans.iter().flat_map(|scan| scan.warnings.iter().cloned()).chain(session.warnings()) {
        writeln!(err, "{warning}")?;
    }
    Ok(Scanned::Results(scans.into_iter().map(|scan| scan.result).collect()))
}
