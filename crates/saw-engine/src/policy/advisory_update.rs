//! Updates the offline advisory database as main's `saw db update` does: each ecosystem asked for,
//! in order, then the manifest over them.

use std::path::Path;

use saw_detect::dependencies::advisories::database::resolved_ecosystems;
use saw_detect::dependencies::advisories::http_status_phrases::http_error;
use saw_detect::dependencies::advisories::{update_ecosystem, write_manifest};
use saw_model::advisory_update::{SavedManifest, UpdateOutcome, UpdateStop, UpdateStopped, UpdateVerdict, UpdatedEcosystem};
use saw_utils::local_time::Now;

pub use saw_detect::dependencies::advisories::{ExportSource, OsvExports, Raised};

/// The `ValueError` family of exceptions.
const REFUSED_REQUESTS: [&str; 5] = ["ValueError", "UnicodeError", "UnicodeDecodeError", "UnicodeEncodeError", "JSONDecodeError"];

/// Build the exception main raises when the advisory host refuses a download. Takes the HTTP
/// status. Returns it.
pub fn refused_download(status: u16) -> Raised {
    http_error(status)
}

fn stopped(raised: Raised) -> UpdateStopped {
    if REFUSED_REQUESTS.contains(&raised.exception.as_str()) {
        UpdateStopped::Refused { exception: raised.exception, text: raised.text }
    } else {
        UpdateStopped::Failed { exception: raised.exception, text: raised.text }
    }
}

/// Update the database in a folder, stopping at the first ecosystem or manifest that cannot be
/// written. Takes the ecosystems asked for, every supported one when none, the folder, where
/// exports come from, and now. Returns what the update did.
pub fn update_advisory_cache(asked: &[String], folder: &Path, source: &dyn ExportSource, now: &Now) -> UpdateOutcome {
    let mut updates = Vec::new();
    let mut stop = None;
    for ecosystem in resolved_ecosystems(asked) {
        match update_ecosystem(&ecosystem, folder, source) {
            Ok(update) => updates.push(update),
            Err(raised) => {
                stop = Some(UpdateStop { ecosystem: Some(ecosystem), stopped: stopped(raised) });
                break;
            }
        }
    }
    let saved = match stop {
        Some(_) => None,
        None => match write_manifest(folder, &updates, now) {
            Ok(manifest) => Some(SavedManifest { snapshot: manifest.snapshot, generated_at: manifest.generated_at }),
            Err(raised) => {
                stop = Some(UpdateStop { ecosystem: None, stopped: stopped(raised) });
                None
            }
        },
    };
    let written = updates
        .into_iter()
        .map(|update| UpdatedEcosystem { ecosystem: update.ecosystem, count: update.entry.count, malicious: update.entry.malicious, vulnerabilities: update.entry.vulnerabilities })
        .collect();
    UpdateOutcome { written, stop, saved }
}

/// Return the overall verdict on an update. Takes what it did.
pub fn update_verdict(outcome: &UpdateOutcome) -> UpdateVerdict {
    match (&outcome.stop, outcome.written.is_empty()) {
        (None, _) => UpdateVerdict::Updated,
        (Some(_), false) => UpdateVerdict::PartlyUpdated,
        (Some(_), true) => UpdateVerdict::Failed,
    }
}

/// Tell whether running the same update again can finish it: it stopped on a failure, not on a
/// request saw cannot carry out. Takes what it did.
pub fn retry_helps(outcome: &UpdateOutcome) -> bool {
    matches!(&outcome.stop, Some(UpdateStop { stopped: UpdateStopped::Failed { .. }, .. }))
}

/// Return the exit status main ends `saw db update` with. Takes what the update did.
pub fn update_exit_status(outcome: &UpdateOutcome) -> u8 {
    match &outcome.stop {
        None => 0,
        Some(UpdateStop { stopped: UpdateStopped::Refused { .. }, .. }) => 2,
        Some(UpdateStop { stopped: UpdateStopped::Failed { .. }, .. }) => 1,
    }
}
