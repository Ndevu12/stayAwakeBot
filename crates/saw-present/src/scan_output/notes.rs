//! The notes a report closes with: what each target's history still stores, and what each target
//! could not cover, named by the targets that owe them.

use saw_model::documents::scan::ScanDocument;
use saw_utils::encodings::surrogate_text::{SurrogateText, SurrogateTextBuilder};

/// Say what each target's history still stores with a payload. Takes the document. Returns one
/// line per target that stores one, named by the target when there are several.
pub fn stored_payloads(document: &ScanDocument) -> Vec<String> {
    let several = document.results.len() != 1;
    document
        .results
        .iter()
        .filter_map(|result| result.stored_payload.as_ref().map(|text| if several { format!("{} — {text}", result.target) } else { text.clone() }))
        .collect()
}

/// Gather the coverage notes, named by the targets that owe them when they are not true of every
/// target. Takes the document. Returns the notes, each once, in the order first met, every file a
/// note names as main holds its path.
pub fn coverage_notes(document: &ScanDocument) -> Vec<SurrogateText> {
    let results = &document.results;
    let per_target: Vec<(&str, Vec<&SurrogateText>)> = results
        .iter()
        .map(|result| {
            let mut notes: Vec<&SurrogateText> = Vec::new();
            for note in &result.notes {
                let is_stored_payload = result.stored_payload.as_deref().is_some_and(|stored| note.view().is(stored));
                if !notes.contains(&note) && !is_stored_payload {
                    notes.push(note);
                }
            }
            (result.target.as_str(), notes)
        })
        .collect();
    let Some((_, first)) = per_target.first() else { return Vec::new() };
    let common: Vec<&SurrogateText> = first.iter().copied().filter(|note| per_target.iter().all(|(_, notes)| notes.contains(note))).collect();
    let mut owners: Vec<(&SurrogateText, Vec<String>)> = Vec::new();
    for (target, notes) in &per_target {
        for note in notes {
            match owners.iter_mut().find(|(known, _)| known == note) {
                Some((_, targets)) => targets.push(target.to_string()),
                None => owners.push((note, vec![target.to_string()])),
            }
        }
    }
    owners
        .into_iter()
        .map(|(note, targets)| {
            if common.contains(&note) || results.len() == 1 {
                return note.clone();
            }
            let mut owned = SurrogateTextBuilder::default();
            owned.push_str(&format!("{} — ", named(&targets)));
            owned.push_view(note.view());
            owned.finish()
        })
        .collect()
}

/// Name the targets a line is about. Takes them in order. Returns the first three, and how many more.
pub fn named(targets: &[String]) -> String {
    let shown = targets[..targets.len().min(3)].join(", ");
    if targets.len() > 3 { format!("{shown} and {} more", targets.len() - 3) } else { shown }
}
