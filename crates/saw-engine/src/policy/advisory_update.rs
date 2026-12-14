//! Updates the offline advisory database as main's `saw db update` does: each ecosystem asked for,
//! in order, then the manifest over them.

use std::path::Path;

use saw_detect::dependencies::advisories::database::resolved_ecosystems;
use saw_detect::dependencies::advisories::http_status_phrases::http_error;
use saw_detect::dependencies::advisories::{update_ecosystem, write_manifest};
use saw_model::advisory_cache::{UpdatedEcosystem, UpdateStopped};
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

/// Update the database in a folder. Takes the ecosystems asked for, every supported one when none,
/// the folder, where exports come from, and now. Returns each ecosystem written, in the order
/// asked, a repeated one each time, or why the update stopped.
pub fn update_advisory_cache(asked: &[String], folder: &Path, source: &dyn ExportSource, now: &Now) -> Result<Vec<UpdatedEcosystem>, UpdateStopped> {
    let mut updates = Vec::new();
    for ecosystem in resolved_ecosystems(asked) {
        updates.push(update_ecosystem(&ecosystem, folder, source).map_err(stopped)?);
    }
    write_manifest(folder, &updates, now).map_err(stopped)?;
    Ok(updates
        .into_iter()
        .map(|update| UpdatedEcosystem { ecosystem: update.ecosystem, malicious: update.entry.malicious, vulnerabilities: update.entry.vulnerabilities })
        .collect())
}

/// Return the exit status main ends `saw db update` with when it stops. Takes why it stopped.
pub fn stopped_exit_status(stopped: &UpdateStopped) -> u8 {
    match stopped {
        UpdateStopped::Refused { .. } => 2,
        UpdateStopped::Failed { .. } => 1,
    }
}
