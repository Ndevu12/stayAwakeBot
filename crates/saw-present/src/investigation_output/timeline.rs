//! Writes every push into a timeline, in CSV and in JSON lines, with Timesketch's columns first.

use saw_model::documents::investigation::{Investigation, PushEffect, PushEvent, RepositoryInvestigation};
use saw_utils::csv::writing::record;
use saw_utils::data_value::Value;
use saw_utils::rfc3339::utc_microseconds;
use saw_utils::safe_text::without_control_characters;

use super::json_values::{object, one_line, text_or_null};
use super::words::{branch_name, effect_name, event_effect_words, push_kind_words};

/// The timeline's columns, Timesketch's own three first.
pub const TIMELINE_COLUMNS: [&str; 11] = ["message", "datetime", "timestamp_desc", "account", "repository", "actor", "reference", "before", "after", "effect", "partly_read"];

/// What each timeline time is.
pub const TIMESTAMP_MEANING: &str = "Push recorded by GitHub";

/// Write the timeline as CSV, its header first and its pushes oldest first.
pub fn timeline_csv(investigation: &Investigation) -> String {
    let mut text = record(&TIMELINE_COLUMNS);
    for (repository, event) in pushes_in_order(investigation) {
        let cells: Vec<String> = timeline_cells(repository, event).into_iter().map(Option::unwrap_or_default).collect();
        text.push_str(&record(&cells));
    }
    text
}

/// Write the timeline as JSON lines, one push per line, oldest first.
pub fn timeline_jsonl(investigation: &Investigation) -> Result<String, String> {
    let mut text = String::new();
    for (repository, event) in pushes_in_order(investigation) {
        let cells = timeline_cells(repository, event).map(|cell| cell.map(|text| without_control_characters(&text)));
        let fields: Vec<(&str, Value)> = TIMELINE_COLUMNS.iter().zip(&cells).map(|(column, cell)| (*column, text_or_null(cell.as_deref()))).collect();
        text.push_str(&one_line(&object(fields))?);
        text.push('\n');
    }
    Ok(text)
}

fn pushes_in_order(investigation: &Investigation) -> Vec<(&RepositoryInvestigation, &PushEvent)> {
    let mut pushes: Vec<(&RepositoryInvestigation, &PushEvent)> = investigation.repositories.iter().flat_map(|repository| repository.events.iter().map(move |event| (repository, event))).collect();
    pushes.sort_by_key(|(_, event)| utc_microseconds(&event.time).map_or((1, 0), |at| (0, at)));
    pushes
}

fn timeline_cells(repository: &RepositoryInvestigation, event: &PushEvent) -> [Option<String>; 11] {
    let who = event.actor.clone().unwrap_or_else(|| "An account the push log does not name".to_string());
    let kind = push_kind_words(&event.kind).map_or_else(|| format!("made a {} push to", event.kind), str::to_string);
    let mut message = format!("{who} {kind} {} in {}/{}", branch_name(&event.reference), repository.account, repository.name);
    if event.effect != PushEffect::None {
        message.push_str(&format!(": {}", event_effect_words(event)));
    }
    if let Some(reason) = &event.unknown {
        message.push_str(&format!("; this push could not be fully read: {reason}"));
    }
    [
        Some(message),
        Some(event.time.clone()),
        Some(TIMESTAMP_MEANING.to_string()),
        Some(repository.account.clone()),
        Some(repository.name.clone()),
        event.actor.clone(),
        Some(event.reference.clone()),
        Some(event.before.clone()),
        Some(event.after.clone()),
        Some(effect_name(event.effect)),
        event.unknown.clone(),
    ]
}
