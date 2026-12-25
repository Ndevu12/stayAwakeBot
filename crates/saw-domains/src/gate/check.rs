//! Checks one repository's SAW Guard gate in a checkout or on GitHub: whether it is gated, how the
//! gate is pinned and configured, whether it is current, and whether the branch requires it.

use std::cell::RefCell;
use std::path::Path;

use saw_model::gate::{FoundGate, GradedStep, GuardStatus, RequirementUnread, UnreadFile};
use saw_platform::network::github::{Fetch, ReadCause};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::config::grade_config;
use super::freshness::{freshness, pinned_scanner_version, scanner_freshness, LatestSawGuard};
use super::local_files::{local_action, local_workflows};
use super::refs::{find_saw_guard_refs, SawGuardRef};
use super::remote::{remote_action, remote_workflows};
use super::workflows::Workflows;
use super::worm_gate::{find_worm_gate, scans_no_change, WormGate};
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

/// Compare a SAW Guard step's pins with the latest releases.
fn graded_step(step: &SawGuardRef, reading: GateReading<'_>) -> GradedStep {
    GradedStep {
        gate: found_gate(step),
        fresh: freshness(step, reading.latest, reading.fetch, reading.token),
        scanner: scanner_freshness(step, reading.latest, reading.fetch, reading.token),
    }
}

/// Describe a repository where no gate was found: without one, or unknown when a file was not read.
fn without_gate(unread: Vec<UnreadFile>, not_parsed: Vec<SurrogateText>, branch: Option<String>) -> GuardStatus {
    let error = unread.first().map(|file| file.said());
    GuardStatus { error, unread, not_parsed, branch, ..GuardStatus::default() }
}

/// Grade the gate found in a repository's workflows. Gives the status, or why a workflow stopped
/// the check.
fn graded(workflows: Workflows, read_action: &dyn Fn(&str) -> Result<Option<String>, UnreadFile>, remote: Option<&RemoteRepository<'_>>, reading: GateReading<'_>) -> Result<GuardStatus, String> {
    let branch = remote.map(|remote| remote.branch.to_string());
    let unread_actions = RefCell::new(Vec::new());
    let noted_action = |uses: &str| {
        Ok(read_action(uses).unwrap_or_else(|file| {
            let mut noted = unread_actions.borrow_mut();
            if !noted.contains(&file) {
                noted.push(file);
            }
            None
        }))
    };
    let found = find_worm_gate(&workflows.texts, &noted_action)?;
    let guarding = matches!(&found, Some(WormGate::SawGuard(gate)) if gate.guards_changes);
    let no_change_scanned = found.is_some() && !guarding && scans_no_change(&workflows.texts, &noted_action)?;
    let not_parsed = workflows.not_parsed();
    let mut unread = workflows.unread;
    unread.extend(unread_actions.into_inner());
    let scans_no_change = no_change_scanned && unread.is_empty();
    let gate = match found {
        None => return Ok(without_gate(unread, not_parsed, branch)),
        Some(WormGate::Other { mechanism, workflow }) => {
            return Ok(GuardStatus { present: true, mechanism: Some(mechanism), gate_file: Some(workflow), scans_no_change, branch, unread, not_parsed, ..GuardStatus::default() });
        }
        Some(WormGate::SawGuard(gate)) => gate,
    };
    let answering = graded_step(&gate, reading);
    let mut other_steps: Vec<GradedStep> = Vec::new();
    for step in find_saw_guard_refs(&workflows.texts).iter().map(|step| graded_step(step, reading)) {
        if step != answering && !other_steps.contains(&step) {
            other_steps.push(step);
        }
    }
    let (mut required, mut requirement_unread, mut protected_by) = (None, None, String::new());
    if remote.is_some() && !reading.token.is_some_and(|token| !token.is_empty()) {
        requirement_unread = Some(RequirementUnread::NotSignedIn);
    } else if let Some(remote) = remote {
        let protection = branch_protection::read(reading.fetch, remote.owner, remote.name, remote.branch, reading.token);
        let is_required = protection.required_checks.contains(&gate.job);
        requirement_unread = protection.unread.filter(|_| !is_required).map(|cause| RequirementUnread::Failed(cause.in_words().to_string()));
        required = Some(is_required).filter(|_| requirement_unread.is_none());
        if protection.protected() {
            protected_by = protection.held_by().to_string();
        }
    }
    Ok(GuardStatus {
        present: true,
        scans_no_change,
        gate: Some(answering),
        other_steps,
        required,
        requirement_unread,
        protected_by,
        branch,
        config: Some(grade_config(&gate)),
        unread,
        not_parsed,
        ..GuardStatus::default()
    })
}

/// Check the gate of a checkout from its working tree. Gives the status, or why a workflow stopped
/// the check.
pub fn check_local(repo: &Path, reading: GateReading<'_>) -> Result<GuardStatus, String> {
    let read_action = |uses: &str| local_action(repo, uses);
    graded(local_workflows(repo), &read_action, None, reading)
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
    let read_action = |uses: &str| remote_action(reading.fetch, owner, name, uses, reading.token);
    let remote = RemoteRepository { owner, name, branch };
    graded(workflows, &read_action, Some(&remote), reading)
}
