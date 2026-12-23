//! Finds each step that uses the SAW Guard action in a repository's workflows, grades its pin, and
//! picks the one that answers whether the repository is gated.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use saw_utils::characters::is_space;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::github_workflow::jobs_by_id;
use saw_utils::patterns::Pattern;
use saw_utils::yaml;

pub use saw_model::gate::Pin;

use super::config::grade_config;
use super::jobs::{runs_on_pull_requests, triggers_on_a_change, WorkflowJobs};
use saw_utils::patterns::Compiled;


static SAW_GUARD_USES: Compiled = LazyLock::new(|| Pattern::new(r"(?i)^Ndevu12/SAW_GUARD@(?P<ref>\S+?)\s*(?:#.*)?$"));
static COMMIT_SHA: Compiled = LazyLock::new(|| Pattern::new(r"(?i)^[0-9a-f]{40}$"));
static EXACT_TAG: Compiled = LazyLock::new(|| Pattern::new(r"^v\d+\.\d+\.\d+$"));

/// One `uses: Ndevu12/SAW_GUARD@<ref>` step: where it sits, its pin, its `with:` value, the permissions in force
/// for its job, whether it runs on every change to the code, and whether its workflow runs on pull requests.
#[derive(Debug, Clone, PartialEq)]
pub struct SawGuardRef {
    pub workflow: SurrogateText,
    pub job: String,
    pub action_ref: String,
    pub pin: Pin,
    pub inputs: Option<Value>,
    pub job_permissions: Option<Value>,
    pub guards_changes: bool,
    pub on_pull_requests: bool,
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

/// Read the reference a step's `uses:` gives the SAW Guard action, none when the step uses something else.
pub(super) fn saw_guard_ref(uses: Option<Value>) -> Option<String> {
    let written = uses.map(|uses| uses.display_text()).unwrap_or_default();
    let pattern = SAW_GUARD_USES.as_ref().ok()?;
    let found = pattern.match_at(written.trim_matches(is_space), 0).ok()??;
    found.group(1).map(String::from)
}

/// Collect the SAW Guard steps of one parsed workflow. Takes the workflow's path and its document.
/// Returns the occurrences in document order.
pub(super) fn refs_in_workflow(path: &SurrogateText, document: &Value) -> Vec<SawGuardRef> {
    let jobs = jobs_by_id(document);
    let mut reachable = WorkflowJobs::new(&jobs);
    let on_a_change = triggers_on_a_change(document);
    let on_pull_requests = runs_on_pull_requests(document);
    let mut found = Vec::new();
    for (job_id, job) in &jobs {
        let Some(Value::List(steps)) = job.get("steps") else { continue };
        let granted = job.get("permissions").or_else(|| document.get("permissions"));
        let guards_changes = on_a_change && reachable.runs_on_every_run(&job_id.display_text());
        for step in steps.iter().filter(|step| step.as_map().is_some()) {
            let Some(action_ref) = saw_guard_ref(step.get("uses")) else { continue };
            let named = job.get("name").filter(Value::is_truthy).unwrap_or_else(|| job_id.clone());
            found.push(SawGuardRef {
                workflow: path.clone(),
                job: named.display_text(),
                pin: classify_pin(&action_ref),
                action_ref,
                inputs: step.get("with"),
                job_permissions: granted.clone(),
                guards_changes,
                on_pull_requests,
            });
        }
    }
    found
}

/// Collect every `uses: Ndevu12/SAW_GUARD@<ref>` in a repository's workflows. Takes each workflow's
/// text by its path. Returns the occurrences in path then document order.
pub fn find_saw_guard_refs(workflows: &BTreeMap<SurrogateText, String>) -> Vec<SawGuardRef> {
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
pub fn find_saw_guard(workflows: &BTreeMap<SurrogateText, String>) -> Option<SawGuardRef> {
    let refs = find_saw_guard_refs(workflows);
    let rank = |(index, gate): &(usize, &SawGuardRef)| {
        let config = grade_config(gate);
        (!gate.guards_changes, !config.standing_write, !config.reports_nothing, config.ignored_inputs.is_empty(), !config.unknown(), *index)
    };
    refs.iter().enumerate().min_by_key(rank).map(|(_, gate)| gate.clone())
}
