//! Whether a workflow says nothing that the gate written in its place would not say too.

use saw_utils::data_value::Value;
use saw_utils::github_workflow::jobs_by_id;
use saw_utils::yaml;

use super::config::SAW_GUARD_DECLARED_INPUTS;
use super::refs::saw_guard_ref;
use super::value_text::folded_text;

/// The permissions a written gate's jobs hold.
const PERMISSIONS: [&str; 4] = ["contents", "pull-requests", "security-events", "issues"];

/// The job of a written gate that scans.
const SCANNING_JOB: &str = "saw-guard";

/// Tell whether a gate's workflow, already on the release, says only what the written gate says,
/// apart from its names, what it may write and inputs the action never receives.
pub fn says_only_what_is_written(held: &str, written: &str) -> bool {
    let (Ok(held), Ok(written)) = (yaml::load(held), yaml::load(written)) else { return false };
    entries(&held).iter().all(|(key, value)| match key.as_text() {
        Some("name") => true,
        Some("permissions") => grants_what_a_gate_may(value),
        Some("jobs") => true,
        _ => entry_of(&written, key).is_some_and(|other| events_are_in(value, &other)),
    }) && jobs_by_id(&held).iter().all(|(id, job)| job_of_the_same_part(&written, id).is_some_and(|other| job_is_in(job, &other)))
}

/// Give the written job of an id, the scanning one for an id the written gate does not have.
fn job_of_the_same_part(written: &Value, id: &Value) -> Option<Value> {
    let jobs = jobs_by_id(written);
    let of_id = jobs.iter().find(|(other, _)| other.same_value(id)).or_else(|| jobs.iter().find(|(other, _)| other.as_text() == Some(SCANNING_JOB)));
    of_id.map(|(_, job)| job.clone())
}

/// List a mapping's entries, none for any other value.
fn entries(value: &Value) -> Vec<(Value, Value)> {
    value.as_map().map(|entries| entries.iter().collect()).unwrap_or_default()
}

fn items(value: &Value) -> Vec<Value> {
    value.as_list().map(|items| items.iter().collect()).unwrap_or_default()
}

fn entry_of(mapping: &Value, key: &Value) -> Option<Value> {
    entries(mapping).into_iter().find(|(other, _)| other.same_value(key)).map(|(_, value)| value)
}

/// Tell whether everything in one value is in another.
fn is_in(held: &Value, written: &Value) -> bool {
    match (held, written) {
        (Value::Map(_), Value::Map(_)) => entries(held).iter().all(|(key, value)| entry_of(written, key).is_some_and(|other| is_in(value, &other))),
        (Value::List(_), Value::List(_)) => items(held).iter().all(|value| items(written).iter().any(|other| is_in(value, other))),
        _ => held.same_value(written),
    }
}

/// Tell whether a workflow runs on no event, or part of one, that another does not run on.
fn events_are_in(held: &Value, written: &Value) -> bool {
    let whole_event = |event: &Value| entry_of(written, event).is_some_and(|other| matches!(other, Value::Null));
    match held {
        Value::Map(_) => is_in(held, written),
        Value::List(_) => items(held).iter().all(whole_event),
        event => whole_event(event),
    }
}

fn grants_what_a_gate_may(permissions: &Value) -> bool {
    permissions.as_text().is_some() || entries(permissions).iter().all(|(name, _)| PERMISSIONS.contains(&folded_text(name).as_str()))
}

fn job_is_in(held: &Value, written: &Value) -> bool {
    entries(held).iter().all(|(key, value)| match (key.as_text(), entry_of(written, key)) {
        (Some("name"), _) => true,
        (Some("permissions"), _) => grants_what_a_gate_may(value),
        (Some("steps"), Some(steps)) => items(value).iter().all(|step| items(&steps).iter().any(|other| step_is_in(step, other))),
        (_, Some(other)) => is_in(value, &other),
        (_, None) => false,
    })
}

fn step_is_in(held: &Value, written: &Value) -> bool {
    let is_the_gate = saw_guard_ref(held.get("uses")).is_some();
    entries(held).iter().all(|(key, value)| match (key.as_text(), entry_of(written, key)) {
        (Some("name"), _) => true,
        (Some("uses"), Some(other)) => action(value) == action(&other),
        (Some("with"), inputs) if is_the_gate => entries(value).iter().all(|(name, value)| input_is_in(name, value, inputs.as_ref())),
        (_, Some(other)) => is_in(value, &other),
        (_, None) => false,
    })
}

/// Tell whether an input of the gate's step is one the action never receives, asks for the fix its own job opens, or is written too.
fn input_is_in(name: &Value, value: &Value, written: Option<&Value>) -> bool {
    let known = folded_text(name);
    !SAW_GUARD_DECLARED_INPUTS.contains(&known.as_str())
        || (known == "remediate" && folded_text(value) == "pr")
        || written.and_then(|inputs| entry_of(inputs, name)).is_some_and(|other| is_in(value, &other))
}

/// Read the action a step uses, without its version.
fn action(uses: &Value) -> String {
    uses.display_text().split('@').next().unwrap_or_default().trim().to_string()
}
