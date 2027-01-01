//! The incident report's sections in order: what happened, entry, spread, now, at risk, clean-up order
//! and what only GitHub Support can do.

use saw_model::documents::investigation::{Investigation, RepositoryState};

use super::cleanup::cleanup_order;
use super::incident_now::now;
use super::incident_spread::{at_risk, spread};
use super::ref_groups::{commits_to_purge, ref_groups};
use super::story::{Block, Line, Section, sentence, value, value_list, words};
use super::incident_now::unknown_arrival_notes;
use super::words::{counted, effect_words, event_effect_words, full_name, short_id};

/// Give the incident report's title.
pub fn incident_title(investigation: &Investigation) -> String {
    format!("Investigation of {}", investigation.accounts.join(", "))
}

/// Give the incident report's sections, in the order an operator reads them.
pub fn incident_sections(investigation: &Investigation) -> Vec<Section> {
    vec![
        what_happened(investigation),
        entry(investigation),
        spread(investigation),
        now(investigation),
        at_risk(investigation),
        Section { heading: "Clean-up order".to_string(), blocks: vec![cleanup_order(investigation)] },
        github_support(investigation),
    ]
}

fn what_happened(investigation: &Investigation) -> Section {
    let count = |state: RepositoryState| investigation.repositories.iter().filter(|repository| repository.state == state).count();
    let mut opening = vec![words(format!("saw investigated {} of ", counted(investigation.repositories.len(), "repository", "repositories")))];
    opening.extend(value_list(&investigation.accounts));
    opening.push(words(format!(
        ". Infected now: {}. Traces at a branch or tag tip: {}. Compromised history: {}. Residue only: {}. To review: {}. Could not be checked: {}. Clean: {}.",
        count(RepositoryState::InfectedNow),
        count(RepositoryState::TracesAtTip),
        count(RepositoryState::CompromisedHistory),
        count(RepositoryState::ResidueOnly),
        count(RepositoryState::Review),
        count(RepositoryState::NotChecked),
        count(RepositoryState::Clean)
    )));
    let mut blocks = vec![Block::Paragraph(opening)];
    let arrival = match &investigation.entry {
        Some(entry) if entry.unknown.is_some() => [sentence("The first arrival of infected content cannot be named, and no account is named for it. "), earliest_shown(&entry.time)].concat(),
        Some(entry) => [vec![words("Infected content first arrived at "), value(&entry.time), words(" in "), value(format!("{}/{}", entry.account, entry.repository)), words(", pushed by ")], actor_line(entry.actor.as_deref()), sentence(".")].concat(),
        None => sentence(no_arrival(investigation)),
    };
    if !investigation.unlisted_accounts.is_empty() {
        let unlisted: Vec<&str> = investigation.unlisted_accounts.iter().map(|unlisted| unlisted.account.as_str()).collect();
        blocks.push(Block::Paragraph([sentence("These accounts' repositories could not be listed, so this investigation does not cover them: "), value_list(&unlisted), sentence(". Run saw investigate on them again.")].concat()));
    }
    blocks.push(Block::Paragraph(arrival));
    let pushers = investigation.payload_pushers();
    if !pushers.is_empty() {
        blocks.push(Block::Paragraph([sentence("These accounts pushed a payload, so the machines they pushed from are infected: "), value_list(&pushers), sentence(".")].concat()));
    }
    blocks.push(Block::Paragraph(sentence(format!(
        "Bursts of force-pushes within two minutes: {}. Repositories at risk (of those investigated): {}.",
        investigation.bursts.len(),
        investigation.at_risk.len()
    ))));
    blocks.push(Block::Paragraph(vec![words("Evidence manifest SHA-256: "), value(&investigation.evidence_manifest_sha256), words(". Compare it with the one the collector shared to know this is the evidence collected.")]));
    blocks.push(Block::Paragraph(sentence("Commit dates are not evidence: a known worm rewrites old commits and keeps their dates. Every time in this report comes from GitHub's push log.")));
    Section { heading: "What happened".to_string(), blocks }
}

fn entry(investigation: &Investigation) -> Section {
    let Some(entry) = &investigation.entry else {
        let blocks = vec![Block::Paragraph(sentence(format!("{} The infection may be older than the log, which starts where each repository's row in Now says.", no_arrival(investigation))))];
        return Section { heading: "Entry".to_string(), blocks };
    };
    let full = format!("{}/{}", entry.account, entry.repository);
    if entry.unknown.is_some() {
        let opening = [sentence("The first bad change cannot be named: the push log does not show where all the infected content came from, so no account is named for it. "), earliest_shown(&entry.time)].concat();
        let ways: Vec<Line> = investigation.repositories.iter().flat_map(unknown_arrival_notes).collect();
        let mut blocks = vec![Block::Paragraph(opening), Block::Items(ways)];
        blocks.extend(brought_blobs(investigation, &full, &entry.blobs));
        return Section { heading: "Entry".to_string(), blocks };
    }
    let mut opening = [
        vec![words("The first bad change is commit "), value(short_id(&entry.commit)), words(" on "), value(&entry.reference), words(" in "), value(&full), words(", pushed by ")],
        actor_line(entry.actor.as_deref()),
        vec![words(" at "), value(&entry.time), words(".")],
    ]
    .concat();
    if entry.pushed_as != entry.commit {
        opening.extend([words(" Pushed as commit "), value(short_id(&entry.pushed_as)), words(".")]);
    }
    let pushed = investigation.repositories.iter().filter(|repository| full_name(repository) == full).flat_map(|repository| &repository.events).find(|event| event.time == entry.time && event.after == entry.pushed_as);
    let how = pushed.map_or_else(|| effect_words(entry.how), event_effect_words);
    let mut blocks = vec![Block::Paragraph(opening)];
    if !how.is_empty() {
        blocks.push(Block::Paragraph(sentence(format!("This push {how}."))));
    }
    blocks.extend(brought_blobs(investigation, &full, &entry.blobs));
    Section { heading: "Entry".to_string(), blocks }
}

/// Give the earliest time the push log shows infected content, or that it shows none.
fn earliest_shown(time: &str) -> Line {
    if time.is_empty() {
        return sentence("The push log shows no time for it.");
    }
    vec![words("The earliest time the push log shows infected content is "), value(time), words(".")]
}

/// Give the blobs an arrival brought, each with the paths it is stored at.
fn brought_blobs(investigation: &Investigation, full: &str, blobs: &[String]) -> Vec<Block> {
    let stored = investigation.repositories.iter().find(|repository| full_name(repository) == full).map(|repository| &repository.payload_blobs);
    let items: Vec<Line> = blobs
        .iter()
        .map(|blob| {
            let paths: Vec<String> = stored.into_iter().flatten().filter(|payload| payload.blob == *blob).flat_map(|payload| payload.paths.clone()).collect();
            let mut line = vec![words("blob "), value(short_id(blob))];
            if !paths.is_empty() {
                line.push(words(" at "));
                line.extend(value_list(&paths));
            }
            line
        })
        .collect();
    if items.is_empty() {
        return Vec::new();
    }
    vec![Block::Paragraph(sentence("It brought:")), Block::Items(items)]
}

fn github_support(investigation: &Investigation) -> Section {
    let mut blocks = vec![Block::Paragraph(sentence("After the clean-up, GitHub still shows removed and overwritten commits to anyone who has their id, and keeps the refs of pull requests. Only GitHub Support can purge those cached views and delete pull request refs."))];
    let mut items = Vec::new();
    for repository in investigation.repositories.iter().filter(|repository| repository.state != RepositoryState::Clean) {
        let groups = ref_groups(repository);
        if !groups.pull_refs.is_empty() {
            items.push([vec![value(full_name(repository)), words(": delete the pull request refs ")], value_list(&groups.pull_refs)].concat());
        }
        let commits = commits_to_purge(repository);
        if !commits.is_empty() {
            items.push([vec![value(full_name(repository)), words(": purge the cached views of commits ")], value_list(&commits)].concat());
        }
        let unreachable: Vec<String> = repository.unreachable_blobs.iter().map(|blob| short_id(blob)).collect();
        if !unreachable.is_empty() {
            items.push([vec![value(full_name(repository)), words(": purge these blobs, stored in the repository and reachable from no branch or tag: ")], value_list(&unreachable)].concat());
        }
    }
    if !items.is_empty() {
        blocks.push(Block::Items(items));
    }
    Section { heading: "What only GitHub Support can do".to_string(), blocks }
}

/// Give an account's login shown as code, or plain words when the push log names none.
pub fn actor_line(actor: Option<&str>) -> Line {
    match actor {
        Some(login) => vec![value(login)],
        None => sentence("an account the push log does not name"),
    }
}

/// Give the sentence for an investigation with no first arrival, claiming no push brought infected
/// content only once every account was listed and every repository read in full.
fn no_arrival(investigation: &Investigation) -> &'static str {
    let read_in_full = investigation.unlisted_accounts.is_empty() && investigation.repositories.iter().all(|repository| repository.state != RepositoryState::NotChecked && repository.partly_read.is_none());
    let brought_traces = investigation.repositories.iter().flat_map(|repository| &repository.events).any(|event| !event.first_arrival_of.is_empty());
    if !read_in_full {
        "No arrival of infected content could be established from the evidence that could be read."
    } else if brought_traces {
        "No push in GitHub's push log brought a payload into these repositories."
    } else {
        "No push in GitHub's push log brought infected content into these repositories."
    }
}
