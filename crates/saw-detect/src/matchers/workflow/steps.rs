//! Reads the steps of a GitHub Actions workflow, names each for a person, and places a finding on
//! the line of the file that holds it.

use saw_utils::data_value::Value;
use saw_utils::github_workflow::jobs_by_id;

use crate::matchers::{FilePath, MatchedFinding, finding_of};
use crate::signatures::Signature;

/// A workflow file: where it is, its parsed form and its text.
pub struct Workflow<'a> {
    pub path: &'a FilePath,
    pub document: &'a Value,
    pub text: &'a str,
}

/// One step of a job, or a job that calls a reusable workflow.
pub struct Step {
    pub job_id: String,
    pub job: Value,
    pub body: Value,
    pub uses: Option<String>,
    pub same_uses_before: usize,
}

impl Step {
    /// Gives what a person reads to find this step: its job and its name, or the action it uses.
    pub fn shown(&self) -> String {
        let name = self.body.get("name").and_then(|name| name.as_text_replacing_surrogates()).filter(|name| !name.trim().is_empty());
        let label = name.or_else(|| self.uses.clone()).unwrap_or_else(|| String::from("a run step"));
        format!("job '{}', step '{}'", clipped(&self.job_id), clipped(label.trim()))
    }

    /// Gives the text of one of the inputs the step passes under `with:`.
    pub fn input(&self, name: &str) -> Option<Value> {
        self.body.get("with").and_then(|inputs| inputs.get(name))
    }

    /// Tells whether the step uses an action, named as `owner/name` in any letter case.
    pub fn uses_action(&self, action: &str) -> bool {
        self.uses.as_deref().and_then(action_of).is_some_and(|used| used == action)
    }

    /// Gives the line of the file that holds this step's `uses:`.
    pub fn uses_line(&self, text: &str) -> Option<u64> {
        let uses = self.uses.as_deref()?;
        line_holding(text, &["uses:", uses], self.same_uses_before)
    }
}

/// Gives an action's `owner/name`, lowercased, or None for a local path or a container image.
pub fn action_of(uses: &str) -> Option<String> {
    let reference = uses.trim();
    if reference.starts_with("./") || reference.starts_with("docker://") {
        return None;
    }
    let named = reference.split('@').next().unwrap_or(reference).to_lowercase();
    let mut parts = named.split('/');
    Some(format!("{}/{}", parts.next()?, parts.next()?))
}

/// Lists every step of every job, and every job that calls a reusable workflow, in file order.
pub fn steps(document: &Value) -> Vec<Step> {
    let mut found: Vec<Step> = Vec::new();
    let mut add = |job_id: &str, job: &Value, body: Value| {
        let uses = body.get("uses").and_then(|uses| uses.as_text_replacing_surrogates()).map(|uses| uses.trim().to_string());
        let same_uses_before = found.iter().filter(|earlier| earlier.uses.is_some() && earlier.uses == uses).count();
        found.push(Step { job_id: job_id.to_string(), job: job.clone(), body, uses, same_uses_before });
    };
    for (id, job) in jobs_by_id(document) {
        let job_id = id.as_text_replacing_surrogates().unwrap_or_else(|| id.display_text());
        if job.get("uses").is_some() {
            add(&job_id, &job, job.clone());
        }
        if let Some(Value::List(items)) = job.get("steps") {
            for body in items.iter().filter(|body| body.as_map().is_some()) {
                add(&job_id, &job, body);
            }
        }
    }
    found
}

/// Gives the line number of the line holding every needle, after `skip` such lines, outside comments.
pub fn line_holding(text: &str, needles: &[&str], skip: usize) -> Option<u64> {
    let holding = |line: &&str| !line.trim_start().starts_with('#') && needles.iter().all(|needle| line.contains(needle));
    let index = text.lines().enumerate().filter(|(_, line)| holding(line)).nth(skip)?.0;
    u64::try_from(index + 1).ok()
}

/// Gives the name of the secret a `${{ … }}` expression in a value reads, when one does.
pub fn secret_read(value: &str) -> Option<String> {
    let mut rest = value;
    while let Some((_, opened)) = rest.split_once("${{") {
        let (inside, after) = opened.split_once("}}").unwrap_or((opened, ""));
        if let Some((_, named)) = inside.split_once("secrets.") {
            let name: String = named.chars().take_while(|letter| letter.is_ascii_alphanumeric() || *letter == '_' || *letter == '-').collect();
            return Some(name);
        }
        rest = after;
    }
    None
}

/// Gives a value shortened for evidence.
pub fn clipped(text: &str) -> String {
    let mut shown: String = text.chars().take(80).collect();
    if text.chars().count() > 80 {
        shown.push('…');
    }
    shown
}

/// Gives a list of values for evidence: the first five, and how many more there are.
pub fn listed(values: &[String]) -> String {
    let mut shown = values.iter().take(5).cloned().collect::<Vec<String>>().join(", ");
    if values.len() > 5 {
        shown.push_str(&format!(" and {} more", values.len() - 5));
    }
    shown
}

/// Builds a finding of a weakness, its evidence written by saw around the file's own words.
pub fn weakness(signature: &Signature, workflow: &Workflow<'_>, evidence: String, line: Option<u64>) -> MatchedFinding {
    let mut finding = finding_of(signature, workflow.path);
    finding.evidence = Some(evidence.into());
    finding.vector = Some(signature.category());
    finding.line = line;
    MatchedFinding { finding, matched_text: None }
}
