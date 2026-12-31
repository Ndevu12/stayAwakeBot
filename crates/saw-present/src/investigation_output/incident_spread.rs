//! The incident report's spread and at-risk sections.

use saw_model::documents::investigation::{Investigation, PushEffect, PushEvent, RepositoryInvestigation};

use super::incident::actor_line;
use super::story::{Block, Line, Section, prose, sentence, value, value_list, words};
use super::words::{branch_name, event_effect_words, full_name, push_kind_line, short_id};

/// The effects of a push that took infected content away.
const REMOVALS: [PushEffect; 2] = [PushEffect::RemovedFromTip, PushEffect::DeletedInfectedBranch];

/// Give the spread: the accounts that moved or removed infected content, the bursts, every push that
/// changed it, and forged merges.
pub fn spread(investigation: &Investigation) -> Section {
    let mut moving: Vec<(&RepositoryInvestigation, &PushEvent)> =
        investigation.repositories.iter().flat_map(|repository| repository.events.iter().map(move |event| (repository, event))).filter(|(_, event)| event.effect != PushEffect::None).collect();
    moving.sort_by_key(|(_, event)| saw_utils::rfc3339::utc_microseconds(&event.time).map_or((1, 0), |at| (0, at)));
    let actors_of = |removal: bool| -> Vec<String> {
        let mut actors: Vec<String> = moving.iter().filter(|(_, event)| REMOVALS.contains(&event.effect) == removal).filter_map(|(_, event)| event.actor.clone()).collect();
        actors.sort();
        actors.dedup();
        actors
    };
    let (movers, removers) = (actors_of(false), actors_of(true));
    let mut blocks = Vec::new();
    blocks.push(Block::Paragraph(if movers.is_empty() { sentence("No named account moved infected content.") } else { [sentence("Accounts whose pushes moved infected content: "), value_list(&movers), sentence(".")].concat() }));
    if !removers.is_empty() {
        blocks.push(Block::Paragraph([sentence("Accounts whose pushes removed infected content: "), value_list(&removers), sentence(".")].concat()));
    }
    let bursts: Vec<Line> = investigation
        .bursts
        .iter()
        .map(|burst| {
            let what = if burst.removals_only { " times within two minutes, each removing infected content, a clean-up, from " } else { " times within two minutes from " };
            [vec![value(&burst.actor), words(format!(" force-pushed {}", burst.count)), words(what), value(&burst.start), words(": ")], value_list(&burst.targets)].concat()
        })
        .collect();
    if !bursts.is_empty() {
        blocks.push(Block::Paragraph(sentence("Bursts of force-pushes:")));
        blocks.push(Block::Items(bursts));
    }
    if !moving.is_empty() {
        let rows = moving
            .iter()
            .map(|(repository, event)| {
                let what = [actor_line(event.actor.as_deref()), push_kind_line(&event.kind), vec![value(branch_name(&event.reference))], sentence(format!(": {}", event_effect_words(event)))].concat();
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
    }
    if !marks.is_empty() {
        blocks.push(Block::Items(marks));
    }
    Section { heading: "Spread".to_string(), blocks }
}

/// Give the repositories at risk, each with its reasons.
pub fn at_risk(investigation: &Investigation) -> Section {
    let items: Vec<Line> = investigation
        .at_risk
        .iter()
        .map(|risk| [vec![value(format!("{}/{}", risk.account, risk.repository)), words(": "), prose(risk.reasons.join("; "))]].concat())
        .collect();
    let blocks = if items.is_empty() { vec![Block::Paragraph(sentence("No repository investigated is at risk by saw's rules."))] } else { vec![Block::Items(items)] };
    Section { heading: "At risk".to_string(), blocks }
}
