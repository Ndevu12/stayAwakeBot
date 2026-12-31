//! The ordered clean-up: the machines first, then each repository by its state, then the accounts' keys.

use saw_model::documents::investigation::{Investigation, RepositoryInvestigation, RepositoryState};

use super::story::{Block, Line, Section, sentence, value, value_list, words};
use super::ref_groups::{commits_to_purge, ref_groups};
use super::words::{full_name, short_id};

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

fn first_steps(investigation: &Investigation) -> Vec<Line> {
    let mut step = vec![words("Do not change any password, token or key yet. First clear every machine that pushed to these repositories: run "), value("saw harden"), words(", then "), value("saw audit"), words(", on each.")];
    let pushers = investigation.payload_pushers();
    if !pushers.is_empty() {
        step.push(words(" These accounts pushed a payload, so the machines they pushed from are infected: "));
        step.extend(value_list(&pushers));
        step.push(words("."));
    }
    vec![step]
}

fn repository_steps(repository: &RepositoryInvestigation) -> Vec<Line> {
    let groups = ref_groups(repository);
    let check_again = vec![words("Run "), value(format!("saw investigate --repo {}", full_name(repository))), words(" again")];
    let mut steps = Vec::new();
    if let Some(reason) = &repository.not_checked {
        steps.push([check_again, vec![words(": it could not be checked: "), value(reason), words(".")]].concat());
        return steps;
    }
    if repository.state == RepositoryState::Review {
        steps.push([sentence("Run "), vec![value("saw scan")], sentence(" on a clone of it and read what it found.")].concat());
        return steps;
    }
    for branch in &groups.branches_now {
        steps.push(vec![words("In a clone of it, check out "), value(*branch), words(", run "), value("saw fix"), words(", review the "), value("security/auto-clean"), words(" branch it prepares and merge it into "), value(*branch), words(".")]);
    }
    let mut add = |opening: Line, names: &[&str], closing: Line| {
        if !names.is_empty() {
            steps.push([opening, value_list(names), closing].concat());
        }
    };
    let tags: Vec<&str> = groups.tags_now.iter().chain(&groups.tags_past).copied().collect();
    add(sentence("Delete these tags, or replace each with one on a clean commit, and withdraw any release made from them: "), &tags, sentence("."));
    let history: Vec<&str> = groups.branches_now.iter().chain(&groups.branches_past).copied().collect();
    let amend = vec![words("Then, in a clone up to date with its remote branches, run "), value("saw fix amend"), words(" to take it out of the past commits of ")];
    add(amend, &history, sentence(". It force-updates those branches: tell collaborators before you run it."));
    add(sentence("Close the pull requests whose refs hold it, then ask GitHub Support to delete these refs: "), &groups.pull_refs, sentence("."));
    add(sentence("Delete these refs, which hold it outside every branch and tag: "), &groups.others, sentence("."));
    add(sentence("Its copy also held these names outside every branch and tag, and they hold it: find what each one is and remove it there: "), &groups.outside_refs, sentence("."));
    let unreachable: Vec<String> = repository.unreachable_blobs.iter().map(|blob| short_id(blob)).collect();
    add(sentence("Ask GitHub Support to purge these blobs, stored in the repository and reachable from no branch or tag: "), &unreachable.iter().map(String::as_str).collect::<Vec<_>>(), sentence("."));
    let commits = commits_to_purge(repository);
    add(sentence("Last, once no branch or tag reaches them, ask GitHub Support to purge the cached views of the commits that carried it and the overwritten commits GitHub still serves: "), &commits.iter().map(String::as_str).collect::<Vec<_>>(), sentence("."));
    steps.push([check_again, sentence(" and check that it reads clean.")].concat());
    steps
}

fn last_steps(investigation: &Investigation) -> Vec<Line> {
    let pushers = investigation.payload_pushers();
    let mut step = vec![words("Once every machine is clear and every repository reads clean, replace the GitHub tokens and SSH keys of the accounts that pushed here")];
    if !pushers.is_empty() {
        step.push(words(", starting with "));
        step.extend(value_list(&pushers));
    }
    step.push(words("."));
    vec![step]
}
