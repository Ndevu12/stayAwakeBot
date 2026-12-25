//! Tells whether a workflow runs on every change to the code, and whether one of its jobs runs
//! whenever the workflow does.

use std::collections::HashMap;

use saw_utils::characters::{is_space, lowercase_text};
use saw_utils::data_value::Value;
use saw_utils::github_workflow::triggers;

use super::value_text::{is_text, stripped_text};

const TRIGGERS_ON_A_CHANGE: [&str; 3] = ["pull_request", "pull_request_target", "push"];
const TRIGGERS_ON_NO_CHANGE: [&str; 4] = ["release", "repository_dispatch", "schedule", "workflow_dispatch"];
const RUNS_ON_ITS_OWN: [&str; 3] = ["", "success()", "always()"];
/// The longest chain of jobs waiting on each other that is followed.
pub const MOST_WAITING_JOBS: usize = 1000;

/// Tell whether a workflow runs on a pull request or a push. Takes the parsed workflow. Returns the
/// answer.
pub fn triggers_on_a_change(document: &Value) -> bool {
    triggers(document).iter().any(|name| TRIGGERS_ON_A_CHANGE.contains(&name.as_str()))
}

/// Tell whether a workflow starts on a schedule, by hand, on a dispatch or on a release alone.
pub fn never_triggers_on_a_change(document: &Value) -> bool {
    let names = triggers(document);
    !names.is_empty() && names.iter().all(|name| TRIGGERS_ON_NO_CHANGE.contains(&name.as_str()))
}

/// Tell whether a workflow runs on a pull request.
pub fn runs_on_pull_requests(document: &Value) -> bool {
    triggers(document).iter().any(|name| name == "pull_request")
}

/// Read a job's `if:` condition in one normal form: outside `${{ }}`, without blanks, lowered.
/// Takes the job. Returns the condition, empty when there is none.
fn condition(job: &Value) -> String {
    let written = job.get("if").map(|written| stripped_text(&written)).unwrap_or_default();
    let inner = written.strip_prefix("${{").and_then(|rest| rest.strip_suffix("}}")).unwrap_or(&written);
    lowercase_text(&inner.chars().filter(|ch| !is_space(*ch)).collect::<String>())
}

/// The jobs of one workflow, found by the id `str` writes for them, with each answer kept.
pub struct WorkflowJobs {
    jobs: Vec<(String, Value)>,
    answers: HashMap<String, bool>,
}

impl WorkflowJobs {
    /// Hold a workflow's jobs. Takes each job with the id it is written under. Returns the jobs.
    pub fn new(jobs: &[(Value, Value)]) -> WorkflowJobs {
        let jobs = jobs.iter().filter(|(id, _)| is_text(id)).map(|(id, job)| (id.display_text(), job.clone())).collect();
        WorkflowJobs { jobs, answers: HashMap::new() }
    }

    /// Tell whether a job runs whenever its workflow runs on a change. Takes the job's id. Returns
    /// the answer.
    pub fn runs_on_every_run(&mut self, job_id: &str) -> bool {
        self.runs_waiting(job_id, &mut Vec::new())
    }

    /// Answer `runs_on_every_run` for a job reached through the jobs waiting on it. Takes the job's
    /// id and those jobs. Returns the answer, kept for the next time the job is reached.
    fn runs_waiting(&mut self, job_id: &str, waiting: &mut Vec<String>) -> bool {
        if waiting.iter().any(|waiter| waiter == job_id) || waiting.len() >= MOST_WAITING_JOBS {
            return false;
        }
        if let Some(known) = self.answers.get(job_id) {
            return *known;
        }
        let Some(job) = self.jobs.iter().find(|(id, _)| id == job_id).map(|(_, job)| job.clone()) else { return false };
        waiting.push(job_id.to_string());
        let answer = self.decide(&job, waiting);
        waiting.pop();
        self.answers.insert(job_id.to_string(), answer);
        answer
    }

    /// Decide whether a job runs on every run from its condition and the jobs it waits on. Takes
    /// the job and the jobs waiting on it. Returns the answer.
    fn decide(&mut self, job: &Value, waiting: &mut Vec<String>) -> bool {
        let condition = condition(job);
        let needs = job.get("needs").filter(Value::is_truthy);
        let needs = match needs {
            None => return condition != "false",
            Some(text) if is_text(&text) => vec![text],
            Some(Value::List(items)) => items.iter().collect(),
            Some(_) => return false,
        };
        if !RUNS_ON_ITS_OWN.contains(&condition.as_str()) {
            return false;
        }
        if condition == "always()" {
            return true;
        }
        needs.iter().all(|needed| self.runs_waiting(&needed.display_text(), waiting))
    }
}
