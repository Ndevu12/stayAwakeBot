//! Names the repositories at risk, each by rule and with a plain reason.

use std::collections::{BTreeMap, BTreeSet};

use saw_model::documents::investigation::{AtRisk, RepositoryInvestigation, RepositoryState};

use super::spread::full_name;
use super::states::PULL_REQUESTS;

/// Give every repository a rule puts at risk, with each rule's reason, by full name.
pub fn at_risk(repositories: &[RepositoryInvestigation], weak_workflows: &BTreeMap<String, Vec<String>>) -> Vec<AtRisk> {
    let mut reasons: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for repository in repositories {
        let name = full_name(repository);
        let mut given = pushers_of_a_payload_elsewhere(repository, repositories);
        given.extend(pull_requests_carrying(repository));
        given.extend(weak_workflows.get(&name).into_iter().flatten().map(|branch| format!("a workflow on {branch} runs on outsiders' events with the repository's secrets")));
        given.extend(shared_with_an_infected_one(repository, repositories));
        if !given.is_empty() {
            reasons.entry(name).or_default().extend(given);
        }
    }
    let by_name: BTreeMap<String, &RepositoryInvestigation> = repositories.iter().map(|repository| (full_name(repository), repository)).collect();
    reasons
        .into_iter()
        .filter_map(|(name, reasons)| by_name.get(&name).map(|repository| AtRisk { account: repository.account.clone(), repository: repository.name.clone(), reasons }))
        .collect()
}

/// Name each account that pushed a new payload to another repository and pushed to this one before.
fn pushers_of_a_payload_elsewhere(repository: &RepositoryInvestigation, repositories: &[RepositoryInvestigation]) -> Vec<String> {
    let pushers: BTreeSet<&str> = repository.events.iter().filter_map(|event| event.actor.as_deref()).collect();
    let mut given = BTreeSet::new();
    for other in repositories.iter().filter(|other| full_name(other) != full_name(repository)) {
        for event in other.events.iter().filter(|event| event.pushed_a_payload()) {
            if let Some(actor) = event.actor.as_deref().filter(|actor| pushers.contains(actor)) {
                given.insert(format!("{actor} pushed to it before, and pushed a new payload to {}", full_name(other)));
            }
        }
    }
    given.into_iter().collect()
}

/// Name each pull request ref that carries a worm's blob while no branch tip does, saying the tips are
/// clean only after a complete reading.
fn pull_requests_carrying(repository: &RepositoryInvestigation) -> Vec<String> {
    if matches!(repository.state, RepositoryState::InfectedNow | RepositoryState::TracesAtTip) {
        return Vec::new();
    }
    let read_in_full = repository.partly_read.is_none() && repository.unread_versions == 0;
    let tips_read = if read_in_full { " while every branch tip is clean" } else { "" };
    let carrying = repository.refs.iter().filter(|state| state.reference.starts_with(PULL_REQUESTS));
    carrying.map(|state| format!("pull request ref {} carries a worm's blob{tips_read}", state.reference)).collect()
}

/// Name each infected repository that holds a carrying commit this one also holds.
fn shared_with_an_infected_one(repository: &RepositoryInvestigation, repositories: &[RepositoryInvestigation]) -> Vec<String> {
    if repository.state == RepositoryState::InfectedNow {
        return Vec::new();
    }
    let own: BTreeSet<&str> = repository.carrying_commits.iter().map(|commit| commit.commit.as_str()).collect();
    let mut given = Vec::new();
    for infected in repositories.iter().filter(|other| other.state == RepositoryState::InfectedNow && full_name(other) != full_name(repository)) {
        let shared: Vec<&str> = infected.carrying_commits.iter().map(|commit| commit.commit.as_str()).filter(|commit| own.contains(commit)).collect();
        if let Some(first) = shared.first() {
            given.push(format!("shares carrying commit {} with {}, which is infected now", &first[..first.len().min(12)], full_name(infected)));
        }
    }
    given
}
