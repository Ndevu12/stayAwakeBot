//! The programs this machine starts on its own. The autorun monitor catches a novel foothold in a
//! known start-up location without a signature, by fusing novelty against a baseline, provenance,
//! content shape and correlation per entry.

pub mod baseline;
pub mod entry;
pub mod grade;
pub mod name_order;
pub mod on_this_host;
pub mod provenance;
pub mod surface;
pub mod windows;

use std::collections::HashMap;

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::PatternError;

use self::baseline::{load_baseline, novelty, save_baseline, BaselineStatus, BaselineStore, Novelty};
use self::entry::{AutorunEntry, DirectoryListing};
use self::grade::{content_signal, correlate, grade, launched_via_interpreter, AttributionFacts, ContentJudges};
use super::models::{could_not_read, HygieneIssue};

/// The finding for an audit whose baseline could not be written.
pub const BASELINE_UNSAVED_ID: &str = "autorun-baseline-not-saved";
/// The finding for removals the baseline could not keep.
pub const REMOVALS_DROPPED_ID: &str = "autorun-removals-dropped";
/// The finding for a baseline that failed its integrity check.
pub const BASELINE_TAMPERED_ID: &str = "autorun-baseline-tampered";

/// What enumerating the surface finds: the entries, and the locations it could not read.
pub type Enumeration = (Vec<AutorunEntry>, Vec<SurrogateText>);

/// The parts the audit probe is given: the surface enumeration, which fills the listing and returns
/// the entries with the locations it could not read, and the attribution of one entry, which
/// answers an unknown attribution when it cannot attribute.
pub struct AutorunSources<'a, A: AttributionFacts> {
    pub enumerate: &'a dyn Fn(&mut DirectoryListing) -> Enumeration,
    pub attribute: &'a dyn Fn(&AutorunEntry) -> A,
}

/// Run the autorun audit: enumerate the surface, attribute and grade every entry, then snapshot the
/// surface and what has gone from it for the next run, an empty surface included. Takes the
/// sources, the content judges and the baseline store. Returns the findings, or why a search stopped.
pub fn check_autorun<A: AttributionFacts>(
    sources: &AutorunSources<'_, A>,
    judges: &ContentJudges<'_>,
    store: &BaselineStore,
) -> Result<Vec<HygieneIssue>, PatternError> {
    let mut listing = DirectoryListing::new();
    let (entries, unread) = (sources.enumerate)(&mut listing);
    let mut issues = if unread.is_empty() { Vec::new() } else { vec![could_not_read(&unread)] };
    let base = load_baseline(store);
    if !entries.is_empty() {
        let attributions: Vec<A> = entries.iter().map(sources.attribute).collect();
        let attributed: HashMap<_, _> = entries.iter().zip(&attributions).map(|(entry, found)| (entry.key(), found.attributed())).collect();
        let novel = novelty(&entries, &base);
        let correlated = correlate(&entries, &attributed, judges.disk);
        for (entry, attribution) in entries.iter().zip(&attributions) {
            let read_referenced = !attribution.attributed() || launched_via_interpreter(entry);
            let shape = content_signal(entry, read_referenced, judges)?;
            let key = entry.key();
            let novelty = novel.get(&key).copied().unwrap_or(Novelty::Known);
            issues.extend(grade(entry, attribution, novelty, &shape, correlated.contains(&key)));
        }
    }
    if base.status == BaselineStatus::Tampered {
        issues.push(tampered_issue());
    }
    let (written, dropped) = save_baseline(store, &entries, &base, &listing);
    if dropped > 0 {
        issues.push(HygieneIssue::new(
            REMOVALS_DROPPED_ID,
            "info",
            "saw could not keep every removal it had recorded",
            "A start-up entry removed earlier would be reported as new if it comes back.",
            "Audit again after checking the start-up surface by hand.",
        ));
    }
    if !written {
        issues.push(HygieneIssue::new(
            BASELINE_UNSAVED_ID,
            "info",
            "This audit could not be remembered for the next run",
            "The next audit will report today's start-up entries as new again.",
            "Make saw's state directory writable by the account running the audit.",
        ));
    }
    Ok(issues)
}

/// Build the finding for a baseline that failed its integrity check. Returns it.
pub fn tampered_issue() -> HygieneIssue {
    HygieneIssue::new(
        BASELINE_TAMPERED_ID,
        "info",
        "Autorun baseline failed its integrity check",
        "The autorun baseline was modified out-of-band, so its novelty signal is ignored this run. Detection is not weakened — every \
         entry was still graded — but a tampered baseline can mean someone tried to launder a foothold into it.",
        "Delete the baseline to re-snapshot from the current (re-graded) surface.",
    )
}
