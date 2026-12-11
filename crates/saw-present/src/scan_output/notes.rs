//! The notes a report closes with: what each target's history still stores, and what each target
//! could not cover, named by the targets that owe them.

use saw_model::documents::scan::ScanDocument;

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
/// target. Takes the document. Returns the notes, each once, in the order first met.
pub fn coverage_notes(document: &ScanDocument) -> Vec<String> {
    let results = &document.results;
    let per_target: Vec<(&str, Vec<&str>)> = results
        .iter()
        .map(|result| {
            let mut notes: Vec<&str> = Vec::new();
            for note in &result.notes {
                if !notes.contains(&note.as_str()) && result.stored_payload.as_deref() != Some(note.as_str()) {
                    notes.push(note);
                }
            }
            (result.target.as_str(), notes)
        })
        .collect();
    let Some((_, first)) = per_target.first() else { return Vec::new() };
    let common: Vec<&str> = first.iter().copied().filter(|note| per_target.iter().all(|(_, notes)| notes.contains(note))).collect();
    let mut owners: Vec<(&str, Vec<String>)> = Vec::new();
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
        .map(|(note, targets)| if common.contains(&note) || results.len() == 1 { note.to_string() } else { format!("{} — {note}", named(&targets)) })
        .collect()
}

/// Name the targets a line is about. Takes them in order. Returns the first three, and how many more.
pub fn named(targets: &[String]) -> String {
    let shown = targets[..targets.len().min(3)].join(", ");
    if targets.len() > 3 { format!("{shown} and {} more", targets.len() - 3) } else { shown }
}
