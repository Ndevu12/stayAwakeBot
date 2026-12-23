//! Checks one repository's SAW Guard gate in a checkout or on GitHub: whether it is gated, how the
//! gate is pinned and configured, whether it is current, and whether the branch requires it.

use std::collections::BTreeMap;
use std::path::Path;

use saw_model::gate::{FoundGate, GuardStatus};
use saw_platform::network::github::{Fetch, ReadCause};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::config::grade_config;
use super::freshness::{freshness, pinned_scanner_version, scanner_freshness, LatestSawGuard};
use super::local_files::{local_action, local_workflows};
use super::refs::SawGuardRef;
use super::remote::{remote_action, remote_workflows};
use super::worm_gate::{find_worm_gate, ActionReader, WormGate};
use crate::host::remote::{branch_protection, read_error};

/// What a check reads GitHub with: the fetch, the token, and the latest SAW Guard release.
#[derive(Clone, Copy)]
pub struct GateReading<'a> {
    pub fetch: Fetch<'a>,
    pub token: Option<&'a str>,
    pub latest: &'a LatestSawGuard,
}

/// The repository and branch of a remote check.
struct RemoteRepository<'a> {
    owner: &'a str,
    name: &'a str,
    branch: &'a str,
}

/// Describe a found SAW Guard step for the report.
fn found_gate(gate: &SawGuardRef) -> FoundGate {
    FoundGate { workflow: gate.workflow.clone(), job: gate.job.clone(), action_ref: gate.action_ref.clone(), pin: gate.pin, pinned_scanner: pinned_scanner_version(gate) }
}

/// Grade the gate found in a repository's workflows. Gives the status, or why a workflow stopped
/// the check.
fn graded(workflows: &BTreeMap<SurrogateText, String>, read_action: ActionReader<'_>, remote: Option<&RemoteRepository<'_>>, reading: GateReading<'_>) -> Result<GuardStatus, String> {
    let branch = remote.map(|remote| remote.branch.to_string());
    let gate = match find_worm_gate(workflows, read_action)? {
        None => return Ok(GuardStatus::default()),
        Some(WormGate::Other { mechanism, workflow }) => {
            return Ok(GuardStatus { present: true, mechanism: Some(mechanism), gate_file: Some(workflow), branch, ..GuardStatus::default() });
        }
        Some(WormGate::SawGuard(gate)) => gate,
    };
    let fresh = freshness(&gate, reading.latest, reading.fetch, reading.token);
    let scanner = scanner_freshness(&gate, reading.latest, reading.fetch, reading.token);
    let (mut required, mut protected_by) = (None, String::new());
    if let Some(remote) = remote.filter(|_| reading.token.is_some_and(|token| !token.is_empty())) {
        let protection = branch_protection::read(reading.fetch, remote.owner, remote.name, remote.branch, reading.token);
        required = Some(protection.required_checks.contains(&gate.job));
        if protection.protected() {
            protected_by = protection.held_by().to_string();
        }
    }
    Ok(GuardStatus {
        present: true,
        gate: Some(found_gate(&gate)),
        fresh: Some(fresh),
        scanner: Some(scanner),
        required,
        protected_by,
        branch,
        config: Some(grade_config(&gate)),
        ..GuardStatus::default()
    })
}

/// Check the gate of a checkout from its working tree. Gives the status, or why a workflow stopped
/// the check.
pub fn check_local(repo: &Path, reading: GateReading<'_>) -> Result<GuardStatus, String> {
    let read_action = |uses: &str| local_action(repo, uses);
    graded(&local_workflows(repo), &read_action, None, reading)
}

/// Check the gate of a GitHub repository named `owner/name`, and whether a branch requires it.
/// Gives the status, or why a workflow stopped the check.
pub fn check_remote(slug: &str, branch: &str, reading: GateReading<'_>) -> Result<GuardStatus, String> {
    let (owner, name) = slug.split_once('/').unwrap_or((slug, ""));
    let workflows = match remote_workflows(reading.fetch, owner, name, reading.token) {
        Ok(workflows) => workflows,
        Err(failure) if failure.cause == ReadCause::NotFound => {
            return Ok(GuardStatus { no_ci: true, branch: Some(branch.to_string()), ..GuardStatus::default() });
        }
        Err(failure) => {
            return Ok(GuardStatus { branch: Some(branch.to_string()), error: Some(read_error(slug, failure.cause.as_str(), failure.retry_after)), ..GuardStatus::default() });
        }
    };
    let read_action = |uses: &str| Ok(remote_action(reading.fetch, owner, name, uses, reading.token));
    let remote = RemoteRepository { owner, name, branch };
    graded(&workflows, &read_action, Some(&remote), reading)
}
