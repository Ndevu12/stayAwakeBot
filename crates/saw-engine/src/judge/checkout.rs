//! Judges what a checkout read in place holds beside its files: a backup a cleanup left unused, the
//! copies an older fix kept, and what a scan of the files checked out leaves to a history scan.

use saw_model::finding::{Confidence, Finding};
use saw_model::judgement::{Gap, GapKind};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::Judgement;

const ROLLBACK_FOLDER: &str = ".saw/rollback";

/// What a checkout read in place holds beside its files.
#[derive(Debug, Clone, PartialEq)]
pub struct CheckoutEvidence {
    pub residue: Option<Finding>,
    pub repository: Option<RepositoryEvidence>,
}

/// What a repository's checkout holds beside its files.
#[derive(Debug, Clone, PartialEq)]
pub struct RepositoryEvidence {
    pub kept_copies: Option<Vec<KeptCopy>>,
    pub history_note: Option<String>,
}

/// A copy an older fix kept of a file it changed or took out.
#[derive(Debug, Clone, PartialEq)]
pub struct KeptCopy {
    /// Where the copy is, relative to the repository, as main holds it.
    pub path: SurrogateText,
    pub fix_committed: bool,
}

/// Add what a checkout holds to its judgement. Takes the evidence and the judgement.
pub(super) fn judge_checkout(checkout: CheckoutEvidence, judgement: &mut Judgement) {
    if let Some(residue) = checkout.residue {
        judgement.findings.push(residue);
    }
    let Some(repository) = checkout.repository else { return };
    match repository.kept_copies {
        None => keep_first_gap(judgement, format!("git could not say what {ROLLBACK_FOLDER}/ holds; run `saw scan` again")),
        Some(copies) if !copies.is_empty() => grade_kept_copies(&copies, judgement),
        Some(_) => {}
    }
    if let Some(note) = repository.history_note {
        judgement.notes.push(note.into());
    }
}

fn keep_first_gap(judgement: &mut Judgement, detail: String) {
    let gaps = &mut judgement.coverage.gaps;
    if gaps.iter().any(|gap| gap.kind != GapKind::Unchecked || gap.detail == detail) {
        return;
    }
    gaps.insert(0, Gap { kind: GapKind::Unreadable, detail });
}

fn grade_kept_copies(copies: &[KeptCopy], judgement: &mut Judgement) {
    for finding in &mut judgement.findings {
        if copies.iter().any(|copy| copy.path.view().points().eq(finding.path.view().points())) {
            finding.confidence = Confidence::Residue;
        }
    }
    let fixed = copies.iter().filter(|copy| copy.fix_committed).count();
    let mut note = format!("{} file(s) in {ROLLBACK_FOLDER}/ are copies an older `saw fix` kept of files it changed or took out.", copies.len());
    if fixed > 0 {
        note.push_str(&format!(" Run `saw fix` to remove the {fixed} whose fix is committed."));
    }
    if fixed < copies.len() {
        note.push_str(&format!(" {} stay until their fix is committed.", copies.len() - fixed));
    }
    judgement.notes.push(note.into());
}
