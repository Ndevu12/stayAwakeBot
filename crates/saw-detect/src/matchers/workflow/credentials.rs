//! Finds where a workflow holds credentials too widely: a personal registry token, a secret's value
//! in a build's settings, a checkout token beside outsiders' code, and no least-privilege permissions.

use saw_utils::data_value::Value;
use saw_utils::github_workflow::{jobs_by_id, triggers};

use crate::matchers::MatchedFinding;
use crate::matchers::workflow::steps::{Step, Workflow, line_holding, listed, secret_read, steps, weakness};
use crate::signatures::Signature;

/// The events that run a workflow where code from outside the repository can run beside its token.
const OUTSIDER_TRIGGERS: [&str; 3] = ["pull_request_target", "workflow_run", "issue_comment"];

/// The `actions/setup-java` inputs that take the NAME of an environment variable.
const SETUP_JAVA_NAMED_INPUTS: [&str; 3] = ["server-password", "server-username", "gpg-passphrase"];

/// Gives the text an input holds, an `${{ env.NAME }}` read from the step's, job's or workflow's `env:`.
fn input_text(workflow: &Workflow<'_>, step: &Step, name: &str) -> Option<String> {
    let text = step.input(name)?.as_text_replacing_surrogates()?;
    let Some(variable) = text.trim().strip_prefix("${{").and_then(|inside| inside.strip_suffix("}}")).and_then(|inside| inside.trim().strip_prefix("env.")) else {
        return Some(text);
    };
    [&step.body, &step.job, workflow.document]
        .into_iter()
        .find_map(|holder| holder.get("env").and_then(|env| env.get(variable.trim())))
        .and_then(|value| value.as_text_replacing_surrogates())
        .or(Some(text))
}

/// Gives the secret a login step's password is, when it is exactly one secret other than `GITHUB_TOKEN`.
fn personal_token(password: &str) -> Option<String> {
    let inside = password.trim().strip_prefix("${{")?.strip_suffix("}}")?.trim();
    let name = inside.strip_prefix("secrets.")?;
    let is_one_name = !name.is_empty() && name.chars().all(|letter| letter.is_ascii_alphanumeric() || letter == '_' || letter == '-');
    (is_one_name && !name.eq_ignore_ascii_case("GITHUB_TOKEN")).then(|| name.to_string())
}

/// Finds the logins to GitHub's registry that use a personal token.
fn registry_logins(signature: &Signature, workflow: &Workflow<'_>) -> Vec<MatchedFinding> {
    let mut found = Vec::new();
    for step in steps(workflow.document).iter().filter(|step| step.uses_action("docker/login-action")) {
        let to_github = input_text(workflow, step, "registry").is_some_and(|registry| registry.to_lowercase().contains("ghcr.io"));
        let Some(secret) = input_text(workflow, step, "password").and_then(|password| personal_token(&password)).filter(|_| to_github) else { continue };
        let line = line_holding(workflow.text, &["password", &format!("secrets.{secret}")], 0);
        found.push(weakness(signature, workflow, format!("{}: logs in to ghcr.io with secrets.{secret}", step.shown()), line));
    }
    found
}

/// Finds the `actions/setup-java` inputs given a secret's value where they take a variable's name.
fn setup_java_secrets(signature: &Signature, workflow: &Workflow<'_>) -> Vec<MatchedFinding> {
    let mut found = Vec::new();
    for step in steps(workflow.document).iter().filter(|step| step.uses_action("actions/setup-java")) {
        for input in SETUP_JAVA_NAMED_INPUTS {
            let Some(secret) = step.input(input).and_then(|value| value.as_text_replacing_surrogates()).as_deref().and_then(secret_read) else { continue };
            let line = line_holding(workflow.text, &[input, "secrets."], 0);
            let evidence = format!("{}: {input} is given the value of secrets.{secret}, not an environment variable's name", step.shown());
            found.push(weakness(signature, workflow, evidence, line));
        }
    }
    found
}

/// Tells whether a checkout step turns off keeping its token.
fn drops_its_token(step: &Step) -> bool {
    match step.input("persist-credentials") {
        Some(Value::Bool(kept)) => !kept,
        Some(value) => value.as_text().is_some_and(|text| text.trim().eq_ignore_ascii_case("false")),
        None => false,
    }
}

/// Finds the checkout steps that keep their token in a workflow outsiders can start.
fn kept_checkout_tokens(signature: &Signature, workflow: &Workflow<'_>) -> Vec<MatchedFinding> {
    let started_by: Vec<String> = triggers(workflow.document).into_iter().filter(|name| OUTSIDER_TRIGGERS.contains(&name.as_str())).collect();
    if started_by.is_empty() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for step in steps(workflow.document).iter().filter(|step| step.uses_action("actions/checkout") && !drops_its_token(step)) {
        let evidence = format!("{}: keeps its token on {} (no persist-credentials: false)", step.shown(), started_by.join(", "));
        found.push(weakness(signature, workflow, evidence, step.uses_line(workflow.text)));
    }
    found
}

/// Finds a workflow with no top-level `permissions:` and a job with none of its own.
fn missing_permissions(signature: &Signature, workflow: &Workflow<'_>) -> Option<MatchedFinding> {
    if workflow.document.get("permissions").is_some() {
        return None;
    }
    let unlimited: Vec<String> = jobs_by_id(workflow.document)
        .into_iter()
        .filter(|(_, job)| job.get("permissions").is_none())
        .map(|(id, _)| id.as_text_replacing_surrogates().unwrap_or_else(|| id.display_text()))
        .collect();
    let first = unlimited.first()?;
    let line = workflow.text.lines().position(|line| line.trim_start().starts_with(&format!("{first}:"))).and_then(|index| u64::try_from(index + 1).ok());
    Some(weakness(signature, workflow, format!("no top-level permissions, and jobs without their own: {}", listed(&unlimited)), line))
}

/// Finds a workflow's credential weaknesses, one check for each signature kind present.
pub fn findings<'s>(workflow: &Workflow<'_>, by_kind: &dyn Fn(&str) -> Option<&'s Signature>) -> Vec<MatchedFinding> {
    let mut found = Vec::new();
    if let Some(signature) = by_kind("registry-login-with-a-personal-token") {
        found.extend(registry_logins(signature, workflow));
    }
    if let Some(signature) = by_kind("setup-java-given-a-secret-value") {
        found.extend(setup_java_secrets(signature, workflow));
    }
    if let Some(signature) = by_kind("checkout-keeps-its-token-for-outsiders") {
        found.extend(kept_checkout_tokens(signature, workflow));
    }
    if let Some(signature) = by_kind("no-least-privilege-permissions") {
        found.extend(missing_permissions(signature, workflow));
    }
    found
}
