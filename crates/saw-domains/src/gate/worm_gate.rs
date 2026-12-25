//! Finds the step that gates a repository on the scanner: the SAW Guard action, a local action
//! that runs saw, or a step that runs saw itself.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use saw_model::gate::Mechanism;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::github_workflow::jobs;
use saw_utils::patterns::{Pattern, PatternError};
use saw_utils::program_text::split_lines;
use saw_utils::read_error::ReadErrorKind;
use saw_utils::yaml::{self, YamlError};

use super::jobs::never_triggers_on_a_change;
use super::refs::{find_saw_guard, refs_in_workflow, SawGuardRef};
use super::value_text::{is_text, stripped_text};

static RUNS_SAW: LazyLock<Result<Pattern, PatternError>> =
    LazyLock::new(|| Pattern::new(r"(?i)(?:^|[\s;&|(])saw\s+(?:scan|audit)\b|\bstayawakebot\b"));

/// The gate a repository runs: the SAW Guard action's step, or another way of running the scanner
/// and the workflow it sits in.
#[derive(Debug, Clone, PartialEq)]
pub enum WormGate {
    SawGuard(SawGuardRef),
    Other { mechanism: Mechanism, workflow: SurrogateText },
}

/// Reads the `action.yml` of a `uses: ./path` local action, none when there is none to read, or the
/// fault that stops the check.
pub type ActionReader<'a> = &'a dyn Fn(&str) -> Result<Option<String>, String>;

/// Tell whether a script or an action invokes the scanner, its comments left out.
pub fn runs_saw(text: &str) -> bool {
    let uncommented: Vec<&str> = split_lines(text).into_iter().map(|line| line.split('#').next().unwrap_or_default()).collect();
    let joined = uncommented.join("\n");
    RUNS_SAW.as_ref().ok().is_some_and(|pattern| pattern.search(&joined).ok().flatten().is_some())
}

/// Tell whether a workflow that cannot be parsed stops the search: a fault past the YAML syntax.
fn stops_the_search(error: &YamlError, recursion_too: bool) -> bool {
    match error.exception() {
        ReadErrorKind::YAMLError => false,
        ReadErrorKind::RecursionError => recursion_too,
        _ => true,
    }
}

/// Find the step of one parsed workflow that runs the scanner without the SAW Guard action.
fn other_gate_in(path: &SurrogateText, document: &Value, read_action: ActionReader<'_>) -> Result<Option<WormGate>, String> {
    for job in jobs(document) {
        let Some(Value::List(steps)) = job.get("steps") else { continue };
        for step in steps.iter().filter(|step| step.as_map().is_some()) {
            let found = |mechanism| Ok(Some(WormGate::Other { mechanism, workflow: path.clone() }));
            if step.get("run").filter(is_text).is_some_and(|run| runs_saw(&run.display_text())) {
                return found(Mechanism::SawRun);
            }
            let uses = step.get("uses").map(|uses| stripped_text(&uses)).unwrap_or_default();
            if uses.starts_with("./") && read_action(&uses)?.is_some_and(|text| runs_saw(&text)) {
                return found(Mechanism::LocalAction);
            }
        }
    }
    Ok(None)
}

/// Find the step that gates a repository on the scanner, from each workflow's text by its path.
/// Gives the gate, none when nothing runs it, or why a workflow stopped the search.
pub fn find_worm_gate(workflows: &BTreeMap<SurrogateText, String>, read_action: ActionReader<'_>) -> Result<Option<WormGate>, String> {
    let parsed: Vec<(&SurrogateText, Result<Value, YamlError>)> = workflows.iter().map(|(path, text)| (path, yaml::load(text))).collect();
    if let Some(error) = parsed.iter().find_map(|(_, document)| document.as_ref().err().filter(|error| stops_the_search(error, false))) {
        return Err(error.to_string());
    }
    if let Some(gate) = find_saw_guard(workflows) {
        return Ok(Some(WormGate::SawGuard(gate)));
    }
    for (path, document) in &parsed {
        match document {
            Err(error) if stops_the_search(error, true) => return Err(error.to_string()),
            Ok(document) if document.as_map().is_some() => {
                if let Some(gate) = other_gate_in(path, document, read_action)? {
                    return Ok(Some(gate));
                }
            }
            _ => {}
        }
    }
    Ok(None)
}

/// Tell whether every workflow that runs the scanner starts on neither a pull request nor a push.
pub fn scans_no_change(workflows: &BTreeMap<SurrogateText, String>, read_action: ActionReader<'_>) -> Result<bool, String> {
    for (path, text) in workflows {
        let Ok(document) = yaml::load(text) else { continue };
        if document.as_map().is_none() || never_triggers_on_a_change(&document) {
            continue;
        }
        if !refs_in_workflow(path, &document).is_empty() || other_gate_in(path, &document, read_action)?.is_some() {
            return Ok(false);
        }
    }
    Ok(true)
}
