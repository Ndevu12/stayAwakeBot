//! Reads what a repository still stores beyond the files checked out, as main's history read does:
//! one stored version of each path per round, judged, and the sentence the rounds come to.

mod beside_another;
mod every_version;
mod sentences;
mod stored_rounds;

pub use every_version::{BlobFinding, JudgedBlob, StoredJudgement};

pub(super) use stored_rounds::StoredRounds;

use std::collections::BTreeSet;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::Path;

use saw_model::finding::Finding;
use saw_platform::deadline::reached;

use super::LocalScan;
use sentences::Covered;

use sentences::HistoryReading;

/// The most stored versions of each path a history read reads.
const ROUNDS: usize = 20;

/// What a history read names when a fault in saw stopped it.
const FAULT: &str = "a fault in saw";

/// What the rounds of a history read found and could not read.
#[derive(Default)]
struct Tally {
    scanned: i64,
    hits: Vec<Finding>,
    unread: BTreeSet<String>,
    elsewhere: BTreeSet<String>,
}

impl LocalScan<'_> {
    /// Read what a repository's history still stores from its judged rounds, a fault included: the sentence the read comes to and whether it found a confirmed payload.
    pub(super) fn history_reading(&self, root: &Path, stored: Option<&StoredRounds>) -> HistoryReading {
        match catch_unwind(AssertUnwindSafe(|| self.read_history(root, stored))) {
            Ok(reading) => reading,
            Err(carried) if reached(&*carried) => resume_unwind(carried),
            Err(_) => sentences::stopped(FAULT),
        }
    }

    fn read_history(&self, root: &Path, stored: Option<&StoredRounds>) -> HistoryReading {
        let Some(stored) = stored else { return sentences::nothing_stored(false, !self.options.external_audit) };
        let versions = stored.versions();
        if versions.is_empty() && stored.links().is_empty() {
            return sentences::nothing_stored(stored.enumerated(), stored.ask_to_clone());
        }
        let mut tally = Tally::default();
        for index in 0..ROUNDS {
            self.deadline.stop_if_passed();
            if index > 0 && stored.round_len(index) == 0 {
                break;
            }
            let round = self.judged_round(root, stored, index);
            tally.scanned += round.len as i64;
            tally.hits.extend(round.hits.iter().cloned());
            tally.unread.extend(round.unread.iter().cloned());
            tally.elsewhere.extend(round.elsewhere.iter().cloned());
        }
        let beside = self.beside_another(root, stored);
        tally.unread.extend(beside.unread.iter().cloned());
        for (_, hit) in &beside.confirmed {
            if !tally.hits.iter().any(|known| known.signature_id == hit.signature_id && known.shown_path() == hit.shown_path()) {
                tally.hits.push(hit.clone());
            }
        }
        let covered = Covered {
            scanned: tally.scanned,
            paths: versions.len(),
            beyond: versions.iter().map(|(_, ids)| ids.len().saturating_sub(ROUNDS)).sum(),
            past: versions.iter().filter(|(_, ids)| ids.len() > ROUNDS).count(),
            enumerated: stored.enumerated(),
            ask_to_clone: stored.ask_to_clone(),
            unread: tally.unread.len(),
            elsewhere: tally.elsewhere.len(),
        };
        sentences::of_rounds(&covered, &tally.hits, stored.links())
    }
}
