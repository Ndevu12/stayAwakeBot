//! Plans the smallest change that gates a repository: install the workflow, repair it, move its SAW
//! Guard steps to a release, or leave a repository that is already gated alone.

use std::collections::BTreeMap;

use saw_model::gate::{GateConfig, Mechanism, SetupAction, SetupPlan, WorkflowChange};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::{code, on_one_line, PLAIN_LIMIT};

use super::config::grade_config;
use super::constants::{SAW_GUARD_ACTION, SAW_GUARD_FILE, SAW_GUARD_NAME};
use super::freshness::pinned_scanner_version;
use super::moved_exactly::{decided_by_the_release, moved_exactly};
use super::own_file::says_only_what_is_written;
use super::pin_rewrite::{installs_from, moved_to};
use super::refs::{find_saw_guard, find_saw_guard_refs, SawGuardRef};
use super::release_pin::ReleasePin;
use super::workflow_text::workflow_text;
use super::worm_gate::{find_worm_gate, ActionReader, WormGate};

/// The release a gate is pinned to, and the branches whose pushes it scans.
#[derive(Debug, Clone, Copy)]
pub struct GateWanted<'a> {
    pub pin: &'a ReleasePin,
    pub push_branches: &'a [String],
}

/// Show the name of an input, as code when it holds more than an input's name does.
fn shown_input(name: &str) -> String {
    let is_ordinary = name.chars().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'));
    if is_ordinary { name.to_string() } else { code(&SurrogateText::from(name), PLAIN_LIMIT) }
}

/// Say what is wrong with how a gate is configured.
pub fn degraded_detail(config: &GateConfig) -> String {
    let mut parts = Vec::new();
    if !config.ignored_inputs.is_empty() {
        let named: Vec<String> = config.ignored_inputs.iter().map(|input| shown_input(input)).collect();
        parts.push(format!("passes {}, which the action never receives", named.join(", ")));
    }
    if config.reports_nothing {
        parts.push("reports a finding nowhere".to_string());
    }
    if config.standing_write {
        parts.push("can write to the repository on every run".to_string());
    }
    parts.join("; ")
}

/// Plan the change a repository's gate needs, from each workflow's text by its path. Gives the plan,
/// or why a workflow stopped it.
pub fn plan_setup(workflows: &BTreeMap<SurrogateText, String>, read_action: ActionReader<'_>, wanted: GateWanted<'_>) -> Result<SetupPlan, String> {
    let gate_file = SurrogateText::from(SAW_GUARD_FILE);
    let whole = || WorkflowChange::whole(gate_file.clone(), workflow_text(&wanted.pin.commit, wanted.push_branches));
    let pinned = |action, path: &SurrogateText| SetupPlan { pinned_to: Some(wanted.pin.commit.clone()), scanner_to: Some(wanted.pin.scanner.clone()), ..SetupPlan::of(action, path.clone()) };
    let gate = match find_worm_gate(workflows, read_action)? {
        None if workflows.contains_key(&gate_file) => return Ok(SetupPlan::of(SetupAction::Occupied, gate_file)),
        None => return Ok(SetupPlan { changes: vec![whole()], ..pinned(SetupAction::Create, &gate_file) }),
        Some(WormGate::Other { mechanism, workflow }) => {
            let how = match mechanism {
                Mechanism::LocalAction => "a local scan action",
                Mechanism::SawRun => "a direct `saw` step",
            };
            return Ok(SetupPlan { detail: Some(how.to_string()), ..SetupPlan::of(SetupAction::AlreadyGuarded, workflow) });
        }
        Some(WormGate::SawGuard(gate)) => gate,
    };
    let steps = find_saw_guard_refs(workflows);
    let mut plan = SetupPlan { scanner_from: pinned_scanner_version(&gate), ..pinned(SetupAction::UpToDate, &gate.workflow) };
    let (mut now, mut not_moved) = (workflows.clone(), None);
    for (path, text) in in_order(workflows, &gate.workflow) {
        let held: Vec<&SawGuardRef> = steps.iter().filter(|step| step.workflow == *path).collect();
        if held.is_empty() || (held.iter().all(|step| holds(step, wanted.pin) && !passes_a_decided_input(step)) && installs_from(text, &wanted.pin.commit)) {
            continue;
        }
        match moved(path, text, wanted.pin) {
            Some(change) => {
                now.insert(path.clone(), change.content.clone());
                plan.changes.push(change);
            }
            None => not_moved = not_moved.or_else(|| Some(path.clone())),
        }
    }
    let graded = find_saw_guard(&now).map(|gate| (grade_config(&gate), gate.workflow));
    let config = graded.as_ref().map(|(config, _)| config);
    plan.detail = config.filter(|config| config.degraded()).map(degraded_detail);
    let needs_rewriting = graded.as_ref().is_some_and(|(config, workflow)| config.needs_rewriting() && *workflow == gate_file) && not_moved.as_ref() != Some(&gate_file);
    let whole = whole();
    let repaired = needs_rewriting && says_only_what_is_written(&now[&gate_file], &whole.content);
    if repaired {
        plan.changes.retain(|change| change.path != gate_file);
        plan.changes.insert(0, whole);
    } else if needs_rewriting {
        plan.detail = plan.detail.map(|detail| format!("{detail}. This file has settings of your own and was kept. To have a new gate written, move it away and run this again"));
    }
    if let Some(path) = not_moved {
        return Ok(SetupPlan { action: SetupAction::Repin, path: path.clone(), changes: Vec::new(), not_moved: Some(path), ..plan });
    }
    plan.action = match plan.changes.first() {
        None => SetupAction::UpToDate,
        Some(_) if repaired => SetupAction::Repair,
        Some(_) if steps.iter().any(|step| !holds(step, wanted.pin)) => SetupAction::Repin,
        Some(_) => SetupAction::Revise,
    };
    Ok(plan)
}

/// List the workflows, the gate's own first.
fn in_order<'a>(workflows: &'a BTreeMap<SurrogateText, String>, first: &'a SurrogateText) -> impl Iterator<Item = (&'a SurrogateText, &'a String)> {
    workflows.get_key_value(first).into_iter().chain(workflows.iter().filter(move |(path, _)| *path != first))
}

/// Tell whether a step is pinned to a release's commit.
fn holds(step: &SawGuardRef, pin: &ReleasePin) -> bool {
    step.action_ref.eq_ignore_ascii_case(&pin.commit)
}

/// Tell whether a step passes the action an input a release decides.
fn passes_a_decided_input(step: &SawGuardRef) -> bool {
    step.inputs.as_ref().and_then(Value::as_map).is_some_and(|inputs| inputs.iter().any(|(name, _)| decided_by_the_release(&name)))
}

/// Move the steps of one workflow to a release, none when more than its pins and the inputs a release decides would change.
fn moved(path: &SurrogateText, text: &str, pin: &ReleasePin) -> Option<WorkflowChange> {
    let steps = moved_to(text, pin);
    let is_whole = !text.contains(char::REPLACEMENT_CHARACTER);
    (is_whole && moved_exactly(text, &steps.text, pin)).then(|| WorkflowChange { path: path.clone(), content: steps.text, pins: steps.pins, taken_out: steps.taken_out })
}

/// Say why a plan cannot be carried out: a workflow in the gate's place, or a step it could not move.
pub fn plan_refusal(plan: &SetupPlan) -> Option<SurrogateText> {
    if plan.action == SetupAction::Occupied {
        return Some(SurrogateText::surrounded(
            "a workflow already exists at ",
            &on_one_line(&plan.path),
            " but isn't a recognizable worm gate — not overwriting it. Remove or rename it, then re-run `saw guard setup`.",
        ));
    }
    let by_hand = format!(
        " but couldn't surgically rewrite its pin — set `uses: {SAW_GUARD_ACTION}@{}` there manually, and take out `version` and `pr-comment`",
        plan.pinned_to.as_deref().unwrap_or_default()
    );
    plan.not_moved.as_ref().map(|path| SurrogateText::surrounded(&format!("found a {SAW_GUARD_NAME} gate in "), &on_one_line(path), &by_hand))
}
