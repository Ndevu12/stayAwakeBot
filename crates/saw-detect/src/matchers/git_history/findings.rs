//! The findings and notes the git-history matcher writes for a merge.

use saw_model::finding::{Confidence, Finding};
use saw_git::history::reads::HistoryReads;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::text_forms::listed;

use saw_git::merge::{ABSENT_FROM_EVERY_PARENT, Liveness, LOADER_REASON_PREFIX, MergeEvidence, introduced_liveness};
use crate::matchers::{FilePath, finding_of};
use crate::signatures::Signature;
use saw_utils::characters::first_characters;

/// Say whether the content a merge introduced at some paths is still in the working tree. Takes the
/// history, the merge and the paths. Returns the clause, per state and never collapsed to removed.
fn liveness_note(history: &dyn HistoryReads, merge: &str, paths: &[String]) -> String {
    let states: Vec<Liveness> = paths.iter().map(|path| introduced_liveness(history, merge, path)).collect();
    let present = states.iter().filter(|state| **state == Liveness::Present).count();
    if present > 0 {
        return format!("{present} of {} {}", paths.len(), Liveness::Present.described());
    }
    for state in [Liveness::Changed, Liveness::Gone] {
        if states.contains(&state) {
            return state.described().to_string();
        }
    }
    Liveness::Unknown.described().to_string()
}

/// Start a merge's finding. Takes the signature, the merge, the evidence and the confidence. Returns
/// the finding.
fn merge_finding(signature: &Signature, merge: &str, evidence: String, confidence: Confidence) -> Finding {
    let mut finding = finding_of(signature, &FilePath::of_text(first_characters(merge, 10)));
    finding.evidence = Some(evidence.into());
    finding.vector = Some("evil-merge".to_string());
    finding.commit_sha = Some(merge.to_string());
    finding.confidence = confidence;
    finding.composed_evidence = true;
    finding
}

fn first_three(paths: &[String]) -> String {
    listed(&paths[..paths.len().min(3)])
}

fn author(history: &dyn HistoryReads, merge: &str) -> String {
    history.author_email(merge).unwrap_or_else(|| "?".to_string())
}

/// Say what a merge added that neither side had, telling whole new files from lines added to files a
/// side already had. Takes the flagged paths with why. Returns the clause.
fn what_the_merge_added(flagged: &MergeEvidence<Signature>) -> String {
    let total = flagged.flagged.len();
    let new = flagged.flagged.values().filter(|reason| reason.as_str() == ABSENT_FROM_EVERY_PARENT).count();
    if new == total {
        return format!("{total} new file(s) this merge added that neither side had");
    }
    let lines = format!("{total} file(s) where this merge added lines neither side had");
    if new == 0 { lines } else { format!("{lines}, {new} of them new files") }
}

/// Build the finding for a merge that added files or lines neither side had. Takes the history, the
/// merge, the flagged paths with why, the loader signature and the heuristic signature. Returns the
/// finding, graded by its loader paths, or None when neither signature is served.
pub fn added_finding(history: &dyn HistoryReads, merge: &str, flagged: &MergeEvidence<Signature>, loader: Option<&Signature>, heuristic: Option<&Signature>) -> Option<Finding> {
    let exact: Vec<&SurrogateText> = flagged.flagged.keys().collect();
    let paths: Vec<String> = exact.iter().map(|path| path.with_surrogates_replaced()).collect();
    let loader_paths: Vec<SurrogateText> = exact.iter().filter(|path| flagged.flagged[**path].starts_with(LOADER_REASON_PREFIX)).map(|path| (*path).clone()).collect();
    let chosen = if loader_paths.is_empty() { heuristic } else { loader };
    let signature = chosen.or(heuristic).or(loader)?;
    let why = &flagged.flagged[loader_paths.first().unwrap_or(exact[0])];
    let evidence = format!(
        "{}; e.g. {} ({why}); {}; by {}",
        what_the_merge_added(flagged),
        first_three(&paths),
        liveness_note(history, merge, &paths),
        author(history, merge),
    );
    let confidence = if signature.text("confidence") == Some("heuristic") { Confidence::Heuristic } else { Confidence::Confirmed };
    let mut finding = merge_finding(signature, merge, evidence, confidence);
    finding.related_paths = paths;
    finding.payload_paths = loader_paths;
    Some(finding)
}

/// Build the finding for an object git refused as part of a SHA-1 collision attack.
pub fn collision_attack_finding(signature: &Signature, oid: &str) -> Finding {
    let mut finding = finding_of(signature, &FilePath::of_text(first_characters(oid, 10)));
    finding.evidence = Some(format!("git refused stored object {oid} as part of a SHA-1 collision attack").into());
    finding.confidence = Confidence::Confirmed;
    finding
}

/// Build the finding for a merge that carries a known payload other than a loader. Takes the
/// history, the merge, its evidence and the signature. Returns the finding.
pub fn payload_finding(history: &dyn HistoryReads, merge: &str, read: &MergeEvidence<Signature>, signature: &Signature) -> Finding {
    let exact: Vec<&SurrogateText> = read.payloads.keys().collect();
    let paths: Vec<String> = exact.iter().map(|path| path.with_surrogates_replaced()).collect();
    let first = &read.payloads[exact[0]];
    let what = match first.get("shown_as").filter(|shown| shown.is_truthy()) {
        Some(shown) => shown.display_text(),
        None => first.get("description").map_or_else(|| first.id(), |description| description.display_text()),
    };
    let evidence = format!(
        "{} file(s) where this merge holds a known payload that neither parent held; e.g. {} ({what}); {}; by {}",
        paths.len(),
        first_three(&paths),
        liveness_note(history, merge, &paths),
        author(history, merge),
    );
    let mut finding = merge_finding(signature, merge, evidence, Confidence::Confirmed);
    finding.related_paths = read.flagged.keys().map(SurrogateText::with_surrogates_replaced).collect();
    finding.payload_paths = exact.into_iter().cloned().collect();
    finding
}

/// Build the finding for a merge whose only files beyond a clean merge could not be read in full.
/// Takes the history, the merge, the paths and the signature. Returns the finding, to check by
/// hand; it names no path for a removal to act on.
pub fn unchecked_finding(history: &dyn HistoryReads, merge: &str, unread: &[String], signature: &Signature) -> Finding {
    let mut paths = unread.to_vec();
    paths.sort();
    let evidence = format!(
        "{} file(s) this merge brought in could not be read in full, so it is not known to be clean; e.g. {}; by {}",
        paths.len(),
        first_three(&paths),
        author(history, merge),
    );
    merge_finding(signature, merge, evidence, Confidence::Heuristic)
}

/// Write the note that files a merge brought in could not all be read for a known payload. Takes the
/// merge and the paths. Returns the note.
pub fn unchecked_note(merge: &str, unread: &[String]) -> String {
    let mut paths = unread.to_vec();
    paths.sort();
    let shown = paths[..paths.len().min(3)].join(", ") + if paths.len() > 3 { " …" } else { "" };
    format!(
        "Merge commit {} brought in {} file(s) that could not be read in full, so it is not known to be clean: {shown}.",
        first_characters(merge, 10),
        paths.len(),
    )
}
