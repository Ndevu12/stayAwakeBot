//! Finds the ways a workflow builds or publishes a container image that expose it: an image pushed
//! from a pull request, and a secret baked into an image through a build argument.

use saw_utils::data_value::Value;
use saw_utils::github_workflow::triggers;

use crate::matchers::MatchedFinding;
use crate::matchers::workflow::steps::{Step, Workflow, clipped, line_holding, secret_read, steps, weakness};
use crate::signatures::Signature;

/// The events that run a workflow for a pull request.
const PULL_REQUEST_TRIGGERS: [&str; 2] = ["pull_request", "pull_request_target"];

/// The conditions that keep a step to pushes, tags or merged pull requests.
const PUBLISH_GUARDS: [&str; 4] = ["github.event_name", "github.ref", "github.head_ref", "github.event.pull_request.merged"];

/// Tells whether a step, or the job that holds it, runs only under a condition that keeps it off pull requests.
fn is_guarded(step: &Step) -> bool {
    [step.body.get("if"), step.job.get("if")]
        .into_iter()
        .flatten()
        .filter_map(|condition| condition.as_text_replacing_surrogates())
        .any(|condition| PUBLISH_GUARDS.iter().any(|guard| condition.contains(guard)))
}

/// Tells whether a `push:` input is literally true, and not an expression.
fn pushes_literally(push: Option<Value>) -> bool {
    match push {
        Some(Value::Bool(pushes)) => pushes,
        Some(value) => value.as_text().is_some_and(|text| text.trim().eq_ignore_ascii_case("true")),
        None => false,
    }
}

/// Tells whether an image name points at a registry on the runner itself.
fn is_on_the_runner(image: &str) -> bool {
    let image = image.trim().trim_matches(['"', '\'']);
    image.starts_with("localhost") || image.starts_with("127.0.0.1")
}

/// Tells whether a build step's `tags:` all name a registry on the runner itself.
fn tags_stay_on_the_runner(step: &Step) -> bool {
    let tags = step.input("tags").and_then(|tags| tags.as_text_replacing_surrogates()).unwrap_or_default();
    let named: Vec<&str> = tags.split(['\n', ',']).map(str::trim).filter(|tag| !tag.is_empty()).collect();
    !named.is_empty() && named.iter().all(|tag| is_on_the_runner(tag))
}

/// Gives the first image a run step's `docker push` sends off the runner, or an empty name for one it cannot read.
fn pushed_off_the_runner(run: &str) -> Option<&str> {
    let mut images = run.match_indices("docker push").map(|(at, phrase)| run[at + phrase.len()..].split_whitespace().find(|word| !word.starts_with('-')).unwrap_or(""));
    images.find(|image| image.is_empty() || !is_on_the_runner(image))
}

/// Gives the line and the words for a step that pushes an image, or None for one that does not.
fn publishing(step: &Step, text: &str) -> Option<(Option<u64>, &'static str)> {
    if step.uses_action("docker/build-push-action") && pushes_literally(step.input("push")) && !tags_stay_on_the_runner(step) {
        return Some((step.uses_line(text), "builds and pushes an image"));
    }
    let run = step.body.get("run")?.as_text_replacing_surrogates()?;
    let image = pushed_off_the_runner(&run)?;
    Some((line_holding(text, &["docker push", image], 0), "runs docker push"))
}

/// Finds the steps that push an image when a pull request runs the workflow.
fn publishing_findings(signature: &Signature, workflow: &Workflow<'_>) -> Vec<MatchedFinding> {
    let on_pull_requests: Vec<String> = triggers(workflow.document).into_iter().filter(|name| PULL_REQUEST_TRIGGERS.contains(&name.as_str())).collect();
    if on_pull_requests.is_empty() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for step in steps(workflow.document).iter().filter(|step| !is_guarded(step)) {
        if let Some((line, what)) = publishing(step, workflow.text) {
            found.push(weakness(signature, workflow, format!("{}: {what} on {}", step.shown(), on_pull_requests.join(", ")), line));
        }
    }
    found
}

/// Gives the value a `--build-arg NAME=value` holds, from the text after `NAME=`.
fn build_arg_value(after: &str) -> &str {
    if let Some(quote) = after.chars().next().filter(|first| *first == '"' || *first == '\'') {
        let inside = &after[1..];
        return inside.split(quote).next().unwrap_or(inside);
    }
    let mut end = 0;
    while end < after.len() {
        let rest = &after[end..];
        if rest.starts_with("${{") {
            end += rest.find("}}").map_or(rest.len(), |close| close + 2);
        } else if rest.starts_with(char::is_whitespace) {
            break;
        } else {
            end += rest.chars().next().map_or(1, char::len_utf8);
        }
    }
    &after[..end]
}

/// Lists the build arguments of a `docker build` command that read a secret, each with the secret's name.
fn build_args_in_command(run: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    if !run.contains("docker build") {
        return found;
    }
    for (_, after) in run.match_indices("--build-arg").map(|(at, flag)| run.split_at(at + flag.len())) {
        let argument = after.trim_start_matches(|letter: char| letter == '=' || letter.is_whitespace()).trim_start_matches(['"', '\'']);
        let Some((name, rest)) = argument.split_once('=') else { continue };
        if name.contains(char::is_whitespace) {
            continue;
        }
        if let Some(secret) = secret_read(build_arg_value(rest)) {
            found.push((name.to_string(), secret));
        }
    }
    found
}

/// Lists the `build-args` input lines of a build step that read a secret, each with the secret's name.
fn build_args_in_input(step: &Step) -> Vec<(String, String)> {
    let Some(arguments) = step.input("build-args").and_then(|value| value.as_text_replacing_surrogates()) else { return Vec::new() };
    arguments
        .lines()
        .filter_map(|line| line.split_once('='))
        .filter_map(|(name, value)| secret_read(value).map(|secret| (name.trim().trim_start_matches('-').trim().to_string(), secret)))
        .collect()
}

/// Finds the build steps that pass a secret into an image through a build argument.
fn build_arg_findings(signature: &Signature, workflow: &Workflow<'_>) -> Vec<MatchedFinding> {
    let mut found = Vec::new();
    for step in steps(workflow.document) {
        let mut passed = if step.uses_action("docker/build-push-action") { build_args_in_input(&step) } else { Vec::new() };
        if let Some(run) = step.body.get("run").and_then(|run| run.as_text_replacing_surrogates()) {
            passed.extend(build_args_in_command(&run));
        }
        for (name, secret) in passed {
            let line = line_holding(workflow.text, &[name.as_str(), &format!("secrets.{secret}")], 0);
            let evidence = format!("{}: build argument {} is given secrets.{secret}", step.shown(), clipped(&name));
            found.push(weakness(signature, workflow, evidence, line));
        }
    }
    found
}

/// Finds a workflow's image weaknesses, one check for each signature kind present.
pub fn findings<'s>(workflow: &Workflow<'_>, by_kind: &dyn Fn(&str) -> Option<&'s Signature>) -> Vec<MatchedFinding> {
    let mut found = Vec::new();
    if let Some(signature) = by_kind("publishes-from-a-pull-request") {
        found.extend(publishing_findings(signature, workflow));
    }
    if let Some(signature) = by_kind("secret-passed-as-a-build-argument") {
        found.extend(build_arg_findings(signature, workflow));
    }
    found
}
