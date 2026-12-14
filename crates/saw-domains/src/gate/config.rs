//! Grades how a found SAW Guard gate is configured: inputs the action never receives, whether a
//! finding leaves the run, and how much write access the scanning job holds.

use saw_utils::data_value::Value;

use super::python_text::folded_text;
use super::refs::SawGuardRef;

/// The inputs the SAW Guard action declares.
pub const SAW_GUARD_DECLARED_INPUTS: [&str; 9] =
    ["version", "config-file", "fail-on", "require-db", "remediate", "github-token", "upload-sarif", "upload-artifact", "pr-comment"];

/// The inputs that carry a finding out of the run.
pub const INPUTS_THAT_REPORT_A_FINDING: [&str; 3] = ["pr-comment", "upload-sarif", "upload-artifact"];

/// The inputs that decide whether and how a finding is reported.
pub const INPUTS_THAT_DECIDE_REPORTING: [&str; 4] = ["pr-comment", "upload-sarif", "upload-artifact", "fail-on"];

/// How a found SAW Guard gate is configured: which inputs the action never receives, whether a
/// finding leaves the run, how much write access the scanning job holds, and what the workflow
/// leaves undecided until it runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GateConfig {
    pub ignored_inputs: Vec<String>,
    pub reports_nothing: bool,
    pub standing_write: bool,
    pub report_only: bool,
    pub unresolved: Vec<String>,
    pub write_unstated: bool,
}

impl GateConfig {
    /// Tell whether the configuration weakens the gate. Returns the answer.
    pub fn degraded(&self) -> bool {
        !self.ignored_inputs.is_empty() || self.reports_nothing || self.standing_write
    }

    /// Tell whether part of the configuration cannot be read from the workflow. Returns the answer.
    pub fn unknown(&self) -> bool {
        !self.unresolved.is_empty() || self.write_unstated
    }

    /// Tell whether the workflow needs rewriting to deliver a finding without standing write access.
    /// Returns the answer.
    pub fn needs_rewriting(&self) -> bool {
        self.reports_nothing || self.standing_write
    }
}

/// Tell whether an input's value turns it on. Takes the value. Returns the answer.
fn truthy(value: &Value) -> bool {
    matches!(folded_text(value).as_str(), "true" | "1" | "yes" | "on")
}

/// Tell whether an input's value is set when the workflow runs. Takes the value. Returns the answer.
fn set_at_run_time(value: &Value) -> bool {
    value.display_text().contains("${{")
}

/// Read a step's inputs by name, trimmed and lowered, a later spelling of a name replacing an
/// earlier one's value. Takes the step's `with:` value. Returns the inputs in the order first written.
fn given_inputs(inputs: Option<&Value>) -> Vec<(String, Value)> {
    let mut given: Vec<(String, Value)> = Vec::new();
    for (name, value) in inputs.and_then(Value::as_map).map(|entries| entries.iter().collect::<Vec<_>>()).unwrap_or_default() {
        let name = folded_text(&name);
        match given.iter_mut().find(|(known, _)| *known == name) {
            Some(entry) => entry.1 = value,
            None => given.push((name, value)),
        }
    }
    given
}

/// Tell whether the scanning job holds write access, and whether its permissions are unstated.
/// Takes the permissions in force for the job. Returns both answers.
fn write_access(permissions: Option<&Value>) -> (bool, bool) {
    match permissions {
        Some(granted @ (Value::Text(_) | Value::TextWithSurrogates(_))) => (folded_text(granted) == "write-all", false),
        Some(granted @ Value::Map(_)) => (granted.get("contents").is_some_and(|contents| folded_text(&contents) == "write"), false),
        _ => (false, true),
    }
}

/// Grade a gate's own configuration from what its workflow states. Takes one occurrence. Returns
/// the grade.
pub fn grade_config(gate: &SawGuardRef) -> GateConfig {
    let given = given_inputs(gate.inputs.as_ref());
    let value_of = |name: &str| given.iter().find(|(known, _)| known == name).map(|(_, value)| value);
    let mut ignored_inputs: Vec<String> = given.iter().map(|(name, _)| name.clone()).filter(|name| !SAW_GUARD_DECLARED_INPUTS.contains(&name.as_str())).collect();
    ignored_inputs.sort();
    let mut unresolved: Vec<String> = INPUTS_THAT_DECIDE_REPORTING.iter().filter(|name| value_of(name).is_some_and(set_at_run_time)).map(|name| name.to_string()).collect();
    unresolved.sort();
    let delivers = INPUTS_THAT_REPORT_A_FINDING.iter().filter_map(|name| value_of(name)).any(|value| truthy(value) || set_at_run_time(value));
    let report_only = value_of("fail-on").is_some_and(|fail_on| folded_text(fail_on) == "never");
    let (standing_write, write_unstated) = write_access(gate.job_permissions.as_ref());
    GateConfig { ignored_inputs, reports_nothing: !delivers, standing_write, report_only, unresolved, write_unstated }
}
