//! The incident report's Now section: each repository's state, the refs that carry the payload, and
//! what could not be checked.

use saw_model::documents::investigation::{Investigation, RepositoryInvestigation};

use super::ref_groups::ref_groups;
use super::story::{Block, Line, Section, sentence, value, value_list, words};
use super::words::{counted, full_name, investigate_again, short_id, state_words, unknown_arrival_line};

/// Give each repository's state now, with the branches, tags and other refs that carry the payload.
pub fn now(investigation: &Investigation) -> Section {
    let rows = investigation
        .repositories
        .iter()
        .map(|repository| {
            let groups = ref_groups(repository);
            let others: Vec<&str> = groups.pull_refs.iter().chain(&groups.others).copied().collect();
            let horizon = match &repository.push_log_from {
                Some(time) => vec![value(time)],
                None => sentence("no push log"),
            };
            vec![vec![value(full_name(repository))], sentence(state_words(repository.state)), value_list(&groups.tips_now()), value_list(&groups.tips_past()), value_list(&others), horizon]
        })
        .collect();
    let header = vec!["Repository", "State", "Branches and tags infected now", "Branches and tags with infected history", "Pull request and other refs that carry it", "Push log starts"];
    let mut blocks = vec![Block::Table { header, rows }];
    let notes: Vec<Line> = investigation.repositories.iter().flat_map(repository_notes).collect();
    if !notes.is_empty() {
        blocks.push(Block::Items(notes));
    }
    Section { heading: "Now".to_string(), blocks }
}

/// Give the lines on what in a repository could not be checked, what GitHub still serves, and what is left to review.
fn repository_notes(repository: &RepositoryInvestigation) -> Vec<Line> {
    let name = full_name(repository);
    let mut notes = Vec::new();
    if let Some(reason) = &repository.not_checked {
        notes.push(vec![value(&name), words(": could not be checked: "), value(reason), words("; run "), value(investigate_again(repository)), words(" again.")]);
    }
    if let Some(reason) = &repository.partly_read {
        notes.push(vec![value(&name), words(": part of it could not be read: "), value(reason), words(".")]);
    }
    if repository.unread_versions > 0 {
        let count = counted(repository.unread_versions as usize, "stored version", "stored versions");
        notes.push(vec![value(&name), words(format!(": part of its history could not be checked: {count} could not be read."))]);
    }
    if !repository.unretrievable.is_empty() {
        let commits: Vec<String> = repository.unretrievable.iter().map(|commit| short_id(commit)).collect();
        notes.push([vec![value(&name), words(": part of its history could not be checked: these commits the push log names could not be fetched from GitHub: ")], value_list(&commits), sentence(".")].concat());
    }
    let overwritten: Vec<String> = ref_groups(repository).overwritten.iter().map(|commit| short_id(commit)).collect();
    if !overwritten.is_empty() {
        notes.push([vec![value(&name), words(": overwritten commits GitHub still serves: ")], value_list(&overwritten), sentence(".")].concat());
    }
    notes.extend(unknown_arrival_notes(repository));
    let unreachable: Vec<String> = repository.unreachable_blobs.iter().map(|blob| short_id(blob)).collect();
    if !unreachable.is_empty() {
        notes.push([vec![value(&name), words(": blobs stored in the repository, reachable from no branch or tag: ")], value_list(&unreachable), sentence(".")].concat());
    }
    for blob in &repository.review_blobs {
        let place = [vec![value(&name), words(": ")], value_list(&blob.paths)].concat();
        notes.push([place, sentence(" needs review: a finding the engine did not confirm ("), value_list(&blob.signature_ids), sentence(").")].concat());
    }
    notes
}

/// Give one line per way a repository's blobs arrived whose arriving push cannot be named, each with its blobs.
pub fn unknown_arrival_notes(repository: &RepositoryInvestigation) -> Vec<Line> {
    let mut ways: Vec<Line> = Vec::new();
    let mut notes: Vec<(Line, Vec<String>)> = Vec::new();
    for arrival in &repository.unknown_arrivals {
        let line = unknown_arrival_line(arrival);
        match ways.iter().position(|known| *known == line) {
            Some(at) => notes[at].1.push(short_id(&arrival.blob)),
            None => {
                ways.push(line.clone());
                notes.push((line, vec![short_id(&arrival.blob)]));
            }
        }
    }
    let name = full_name(repository);
    notes.into_iter().map(|(line, blobs)| [vec![value(&name), words(": blobs ")], value_list(&blobs), vec![words(" ")], line, sentence(".")].concat()).collect()
}
