//! The incident report's spread, now and at-risk sections.

use saw_model::documents::investigation::{Investigation, PushEffect, PushEvent, RepositoryInvestigation};

use super::incident::actor_line;
use super::story::{Block, Line, Section, prose, sentence, value, value_list, words};
use super::words::{branch_name, counted, effect_words, full_name, push_kind_words, short_id, state_words};

/// Give the spread: the accounts used, the bursts, every push that moved infected content, forged merges and erased commits.
pub fn spread(investigation: &Investigation) -> Section {
    let mut moving: Vec<(&RepositoryInvestigation, &PushEvent)> =
        investigation.repositories.iter().flat_map(|repository| repository.events.iter().map(move |event| (repository, event))).filter(|(_, event)| event.effect != PushEffect::None).collect();
    moving.sort_by(|left, right| left.1.time.cmp(&right.1.time));
    let mut actors: Vec<String> = moving.iter().filter_map(|(_, event)| event.actor.clone()).collect();
    actors.sort();
    actors.dedup();
    let mut blocks = Vec::new();
    blocks.push(Block::Paragraph(if actors.is_empty() { sentence("No named account moved infected content.") } else { [sentence("Accounts whose pushes moved infected content: "), value_list(&actors), sentence(".")].concat() }));
    let bursts: Vec<Line> = investigation
        .bursts
        .iter()
        .map(|burst| [vec![value(&burst.actor), words(format!(" force-pushed {} times within two minutes from ", burst.count)), value(&burst.start), words(": ")], value_list(&burst.targets)].concat())
        .collect();
    if !bursts.is_empty() {
        blocks.push(Block::Paragraph(sentence("Bursts of force-pushes:")));
        blocks.push(Block::Items(bursts));
    }
    if !moving.is_empty() {
        let rows = moving
            .iter()
            .map(|(repository, event)| {
                let what = [actor_line(event.actor.as_deref()), sentence(format!(" {} ", push_kind_words(&event.kind))), vec![value(branch_name(&event.reference))], sentence(format!(": {}", effect_words(event.effect)))].concat();
                vec![vec![value(&event.time)], vec![value(full_name(repository))], what]
            })
            .collect();
        blocks.push(Block::Table { header: vec!["Time", "Repository", "What happened"], rows });
    }
    let mut marks = Vec::new();
    for repository in &investigation.repositories {
        for commit in repository.carrying_commits.iter().filter(|commit| commit.forged_merge) {
            marks.push(vec![words("A forged merge, commit "), value(short_id(&commit.commit)), words(" in "), value(full_name(repository)), words(", carries the payload.")]);
        }
        if !repository.unretrievable.is_empty() {
            let erased: Vec<String> = repository.unretrievable.iter().map(|commit| short_id(commit)).collect();
            marks.push([vec![value(full_name(repository)), words(": GitHub no longer serves these commits the push log names, so they could not be read: ")], value_list(&erased)].concat());
        }
    }
    if !marks.is_empty() {
        blocks.push(Block::Items(marks));
    }
    Section { heading: "Spread".to_string(), blocks }
}

/// Give each repository's state now, with the branches and other refs that carry the payload.
pub fn now(investigation: &Investigation) -> Section {
    let rows = investigation
        .repositories
        .iter()
        .map(|repository| {
            let heads = |at_tip: bool| -> Vec<&str> {
                repository.refs.iter().filter(|state| state.reference.starts_with("refs/heads/") && state.tip_blobs.is_empty() != at_tip && (at_tip || state.history_carries)).map(|state| branch_name(&state.reference)).collect()
            };
            let others: Vec<&str> = repository.refs.iter().filter(|state| !state.reference.starts_with("refs/heads/")).map(|state| state.reference.as_str()).collect();
            let horizon = match &repository.push_log_from {
                Some(time) => vec![value(time)],
                None => sentence("no push log"),
            };
            vec![vec![value(full_name(repository))], sentence(state_words(repository.state)), value_list(&heads(true)), value_list(&heads(false)), value_list(&others), horizon]
        })
        .collect();
    let header = vec!["Repository", "State", "Branches infected now", "Branches with infected history", "Other refs that carry it", "Push log starts"];
    let mut blocks = vec![Block::Table { header, rows }];
    let notes = unchecked_and_review(investigation);
    if !notes.is_empty() {
        blocks.push(Block::Items(notes));
    }
    Section { heading: "Now".to_string(), blocks }
}

/// Give a line for each repository whose history was not all checked, and for each file left to review.
fn unchecked_and_review(investigation: &Investigation) -> Vec<Line> {
    let mut notes = Vec::new();
    for repository in &investigation.repositories {
        if repository.unread_versions > 0 {
            let count = counted(repository.unread_versions as usize, "stored version", "stored versions");
            notes.push([vec![value(full_name(repository))], sentence(format!(": part of its history could not be checked: {count} could not be read."))].concat());
        }
        for blob in &repository.review_blobs {
            let place = [vec![value(full_name(repository))], sentence(": "), value_list(&blob.paths)].concat();
            notes.push([place, sentence(" needs review: a finding the engine did not confirm ("), value_list(&blob.signature_ids), sentence(").")].concat());
        }
    }
    notes
}

/// Give the repositories at risk, each with its reasons.
pub fn at_risk(investigation: &Investigation) -> Section {
    let items: Vec<Line> = investigation
        .at_risk
        .iter()
        .map(|risk| [vec![value(format!("{}/{}", risk.account, risk.repository)), words(": "), prose(risk.reasons.join("; "))]].concat())
        .collect();
    let blocks = if items.is_empty() { vec![Block::Paragraph(sentence("No other repository is at risk by saw's rules."))] } else { vec![Block::Items(items)] };
    Section { heading: "At risk".to_string(), blocks }
}
