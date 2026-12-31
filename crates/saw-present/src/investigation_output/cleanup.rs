//! The ordered clean-up: the machines first, then each repository by its state, then the accounts' keys.

use saw_model::documents::investigation::{Investigation, RepositoryInvestigation, RepositoryState};

use super::story::{Block, Line, Section, sentence, value, value_list, words};
use super::words::{branch_name, full_name, short_id};

/// Give the clean-up checklist: what comes first, one section per repository to clean, and what comes last.
pub fn cleanup_sections(investigation: &Investigation) -> Vec<Section> {
    let mut sections = vec![Section { heading: "Before anything else".to_string(), blocks: vec![Block::Steps(first_steps(investigation))] }];
    for repository in investigation.repositories.iter().filter(|repository| repository.state != RepositoryState::Clean) {
        sections.push(Section { heading: full_name(repository), blocks: vec![Block::Steps(repository_steps(repository))] });
    }
    let clean: Vec<String> = investigation.repositories.iter().filter(|repository| repository.state == RepositoryState::Clean).map(full_name).collect();
    let mut last = vec![Block::Steps(last_steps(investigation))];
    if !clean.is_empty() {
        last.push(Block::Paragraph([vec![words("Nothing to clean in: ")], value_list(&clean)].concat()));
    }
    sections.push(Section { heading: "Last".to_string(), blocks: last });
    sections
}

/// Give the whole clean-up as one ordered list, each repository's steps named by the repository.
pub fn cleanup_order(investigation: &Investigation) -> Block {
    let mut steps = first_steps(investigation);
    for repository in investigation.repositories.iter().filter(|repository| repository.state != RepositoryState::Clean) {
        for step in repository_steps(repository) {
            steps.push([vec![value(full_name(repository)), words(": ")], step].concat());
        }
    }
    steps.extend(last_steps(investigation));
    Block::Steps(steps)
}

/// Give every account whose push brought a new payload, sorted.
pub fn payload_pushers(investigation: &Investigation) -> Vec<String> {
    let mut actors: Vec<String> = investigation.repositories.iter().flat_map(|repository| &repository.events).filter(|event| event.new_payload).filter_map(|event| event.actor.clone()).collect();
    actors.sort();
    actors.dedup();
    actors
}

fn first_steps(investigation: &Investigation) -> Vec<Line> {
    let mut step = vec![words("Do not change any password, token or key yet. First clear every machine that pushed to these repositories: run "), value("saw harden"), words(", then "), value("saw audit"), words(", on each.")];
    let pushers = payload_pushers(investigation);
    if !pushers.is_empty() {
        step.push(words(" These accounts pushed a payload, so the machines they pushed from are infected: "));
        step.extend(value_list(&pushers));
        step.push(words("."));
    }
    vec![step]
}

fn repository_steps(repository: &RepositoryInvestigation) -> Vec<Line> {
    let heads_now: Vec<&str> = repository.refs.iter().filter(|state| state.reference.starts_with("refs/heads/") && !state.tip_blobs.is_empty()).map(|state| branch_name(&state.reference)).collect();
    let heads_past: Vec<&str> = repository.refs.iter().filter(|state| state.reference.starts_with("refs/heads/") && state.tip_blobs.is_empty() && state.history_carries).map(|state| branch_name(&state.reference)).collect();
    let pull_refs: Vec<&str> = repository.refs.iter().filter(|state| state.reference.starts_with("refs/pull/")).map(|state| state.reference.as_str()).collect();
    let mut steps = Vec::new();
    if repository.state == RepositoryState::Review {
        steps.push([sentence("Run "), vec![value("saw scan")], sentence(" on a clone of it and read what it found.")].concat());
        return steps;
    }
    if !heads_now.is_empty() {
        let mut step = vec![words("Run "), value("saw fix"), words(" in a clone of it, review the clean-up branch it prepares and merge it. Branches to clean: ")];
        step.extend(value_list(&heads_now));
        step.push(words("."));
        steps.push(step);
    }
    if !heads_past.is_empty() {
        let mut step = vec![words("The payload is still in the past commits of ")];
        step.extend(value_list(&heads_past));
        step.extend([words(". "), value("saw fix amend"), words(" amends those commits and force-updates the branches: tell collaborators before you run it.")]);
        steps.push(step);
    }
    if !pull_refs.is_empty() {
        let mut step = vec![words("Close the pull requests whose refs hold it, then ask GitHub Support to delete these refs: ")];
        step.extend(value_list(&pull_refs));
        step.push(words("."));
        steps.push(step);
    }
    let commits: Vec<String> = repository.carrying_commits.iter().map(|commit| short_id(&commit.commit)).collect();
    if !commits.is_empty() {
        let mut step = vec![words("Ask GitHub Support to purge the cached views of the commits that carried it: ")];
        step.extend(value_list(&commits));
        step.push(words("."));
        steps.push(step);
    }
    steps.push([sentence("Run "), vec![value("saw scan")], sentence(" on a fresh clone and check that it reads clean.")].concat());
    steps
}

fn last_steps(investigation: &Investigation) -> Vec<Line> {
    let pushers = payload_pushers(investigation);
    let mut step = vec![words("Once every machine is clear and every repository reads clean, replace the GitHub tokens and SSH keys of the accounts that pushed here")];
    if !pushers.is_empty() {
        step.push(words(", starting with "));
        step.extend(value_list(&pushers));
    }
    step.push(words("."));
    vec![step]
}
