//! The incident report's spread and at-risk sections.

use saw_model::documents::investigation::{ForcePushBurst, Investigation, PushEffect, PushEvent, RepositoryInvestigation};

use super::incident::actor_line;
use super::story::{Block, Line, Section, prose, sentence, value, value_list, words};
use super::words::{branch_name, event_effect_words, full_name, push_kind_line, short_id};

/// The effects of a push that took infected content away.
const REMOVALS: [PushEffect; 2] = [PushEffect::RemovedFromTip, PushEffect::DeletedInfectedBranch];

/// Give the spread: the accounts that moved or removed infected content, the bursts, every push that
/// changed it, and forged merges.
pub fn spread(investigation: &Investigation) -> Section {
    let mut shown: Vec<(&RepositoryInvestigation, &PushEvent)> = investigation
        .repositories
        .iter()
        .flat_map(|repository| repository.events.iter().map(move |event| (repository, event)))
        .filter(|(_, event)| event.effect != PushEffect::None || event.unknown.is_some())
        .collect();
    shown.sort_by_key(|(_, event)| saw_utils::rfc3339::utc_microseconds(&event.time).map_or((1, 0), |at| (0, at)));
    let moving: Vec<&(&RepositoryInvestigation, &PushEvent)> = shown.iter().filter(|(_, event)| event.effect != PushEffect::None).collect();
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
    for (spreading, heading) in [(true, "Bursts of force-pushes that brought new infected content:"), (false, "Other bursts of force-pushes:")] {
        let bursts: Vec<Line> = investigation.bursts.iter().filter(|burst| (burst.brought_new > 0) == spreading).map(burst_line).collect();
        if !bursts.is_empty() {
            blocks.push(Block::Paragraph(sentence(heading)));
            blocks.push(Block::Items(bursts));
        }
    }
    if !shown.is_empty() {
        let rows = shown
            .iter()
            .map(|(repository, event)| {
                let mut what = [actor_line(event.actor.as_deref()), push_kind_line(&event.kind), vec![value(branch_name(&event.reference))]].concat();
                if event.effect != PushEffect::None {
                    what.extend(sentence(format!(": {}", event_effect_words(event))));
                }
                if let Some(reason) = &event.unknown {
                    what.extend([words("; this push could not be fully read: "), value(reason)]);
                }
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

/// Give one burst described by what its pushes did, with counts.
fn burst_line(burst: &ForcePushBurst) -> Line {
    let counts = format!(": {} removed it, {} pushed existing content again, {} brought new content, to ", burst.removed, burst.pushed_again, burst.brought_new);
    [vec![value(&burst.actor), words(format!(" force-pushed {} times in two minutes from ", burst.count)), value(&burst.start), words(counts)], value_list(&burst.targets)].concat()
}

/// Give the repositories at risk, each with its reasons.
pub fn at_risk(investigation: &Investigation) -> Section {
    let items: Vec<Line> = investigation
        .at_risk
        .iter()
        .map(|risk| [vec![value(format!("{}/{}", risk.account, risk.repository)), words(": "), prose(risk.reasons.join("; "))]].concat())
        .collect();
    let blocks = if items.is_empty() { vec![Block::Paragraph(sentence("No additional risk was identified in the repositories investigated."))] } else { vec![Block::Items(items)] };
    Section { heading: "At risk".to_string(), blocks }
}
