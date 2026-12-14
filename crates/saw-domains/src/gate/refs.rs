//! Finds each step that uses the SAW Guard action in a repository's workflows, grades its pin, and
//! picks the one that answers whether the repository is gated.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use saw_utils::characters::is_space;
use saw_utils::data_value::Value;
use saw_utils::github_workflow::jobs_by_id;
use saw_utils::patterns::{Pattern, PatternError};
use saw_utils::yaml;

use super::config::grade_config;
use super::jobs::{triggers_on_a_change, WorkflowJobs};

type Compiled = LazyLock<Result<Pattern, PatternError>>;

static SAW_GUARD_USES: Compiled = LazyLock::new(|| Pattern::new(r"(?i)^Ndevu12/SAW_GUARD@(?P<ref>\S+?)\s*(?:#.*)?$"));
static COMMIT_SHA: Compiled = LazyLock::new(|| Pattern::new(r"(?i)^[0-9a-f]{40}$"));
static EXACT_TAG: Compiled = LazyLock::new(|| Pattern::new(r"^v\d+\.\d+\.\d+$"));

/// How a `uses:` reference pins the action: to a commit, to an exact release tag, or to a name
/// that can move.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pin {
    Sha,
    Tag,
    Floating,
}

impl Pin {
    /// Name the pin as main names it. Returns the name.
    pub fn as_str(self) -> &'static str {
        match self {
            Pin::Sha => "sha",
            Pin::Tag => "tag",
            Pin::Floating => "floating",
        }
    }
}

/// One `uses: Ndevu12/SAW_GUARD@<ref>` occurrence: the workflow and job it sits in, the reference
/// and its pin, the step's `with:` value and the permissions in force for its job, and whether it
/// runs on every change to the code.
#[derive(Debug, Clone, PartialEq)]
pub struct SawGuardRef {
    pub workflow: String,
    pub job: String,
    pub action_ref: String,
    pub pin: Pin,
    pub inputs: Option<Value>,
    pub job_permissions: Option<Value>,
    pub guards_changes: bool,
}

/// Tell whether a pattern matches at the start of a text. Takes the pattern and the text. Returns
/// the answer, no when the pattern cannot answer.
fn matches_at_start(pattern: &Compiled, text: &str) -> bool {
    pattern.as_ref().ok().and_then(|pattern| pattern.match_at(text, 0).ok().flatten()).is_some()
}

/// Grade how a reference pins the action. Takes the reference. Returns the pin.
pub fn classify_pin(action_ref: &str) -> Pin {
    if matches_at_start(&COMMIT_SHA, action_ref) {
        Pin::Sha
    } else if matches_at_start(&EXACT_TAG, action_ref) {
        Pin::Tag
    } else {
        Pin::Floating
    }
}

/// Read the reference a step's `uses:` gives the SAW Guard action. Takes the `uses:` value, none
/// when the step has none. Returns the reference, or none when the step uses something else.
fn saw_guard_ref(uses: Option<Value>) -> Option<String> {
    let written = uses.map(|uses| uses.display_text()).unwrap_or_default();
    let pattern = SAW_GUARD_USES.as_ref().ok()?;
    let found = pattern.match_at(written.trim_matches(is_space), 0).ok()??;
    found.group(1).map(String::from)
}

/// Collect the SAW Guard steps of one parsed workflow. Takes the workflow's path and its document.
/// Returns the occurrences in document order.
fn refs_in_workflow(path: &str, document: &Value) -> Vec<SawGuardRef> {
    let jobs = jobs_by_id(document);
    let mut reachable = WorkflowJobs::new(&jobs);
    let on_a_change = triggers_on_a_change(document);
    let mut found = Vec::new();
    for (job_id, job) in &jobs {
        let Some(Value::List(steps)) = job.get("steps") else { continue };
        let granted = job.get("permissions").or_else(|| document.get("permissions"));
        let guards_changes = on_a_change && reachable.runs_on_every_run(&job_id.display_text());
        for step in steps.iter().filter(|step| step.as_map().is_some()) {
            let Some(action_ref) = saw_guard_ref(step.get("uses")) else { continue };
            let named = job.get("name").filter(Value::is_truthy).unwrap_or_else(|| job_id.clone());
            found.push(SawGuardRef {
                workflow: path.to_string(),
                job: named.display_text(),
                pin: classify_pin(&action_ref),
                action_ref,
                inputs: step.get("with"),
                job_permissions: granted.clone(),
                guards_changes,
            });
        }
    }
    found
}

/// Collect every `uses: Ndevu12/SAW_GUARD@<ref>` in a repository's workflows. Takes each workflow's
/// text by its path. Returns the occurrences in path then document order.
pub fn find_saw_guard_refs(workflows: &BTreeMap<String, String>) -> Vec<SawGuardRef> {
    let mut found = Vec::new();
    for (path, text) in workflows {
        let Ok(document) = yaml::load(text) else { continue };
        if document.as_map().is_some() {
            found.extend(refs_in_workflow(path, &document));
        }
    }
    found
}

/// Pick the occurrence that answers whether the repository is gated. Takes each workflow's text
/// by its path. Returns that occurrence, if any.
pub fn find_saw_guard(workflows: &BTreeMap<String, String>) -> Option<SawGuardRef> {
    let refs = find_saw_guard_refs(workflows);
    let rank = |(index, gate): &(usize, &SawGuardRef)| {
        let config = grade_config(gate);
        (!gate.guards_changes, !config.standing_write, !config.reports_nothing, config.ignored_inputs.is_empty(), !config.unknown(), *index)
    };
    refs.iter().enumerate().min_by_key(rank).map(|(_, gate)| gate.clone())
}
