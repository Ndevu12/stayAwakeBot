//! `saw scan --require-db`'s gate: the advisory database a run that requires one reads, checked
//! before the run starts.

use std::io::{self, Write};

use saw_engine::policy::advisory_cache::{CacheRequirements, advisory_cache_folder, advisory_cache_report};
use saw_model::advisory_cache::CacheReading;

use super::run::ScanRun;

/// Tell whether the advisory database a run that requires one reads can be used, the gate
/// `--require-db` sets, writing why not to the error stream.
pub(super) fn database_usable(needs: &ScanRun, err: &mut dyn Write) -> io::Result<bool> {
    let folder = advisory_cache_folder(needs.environment, None);
    let report = advisory_cache_report(&folder, &needs.now, CacheRequirements { snapshot: None, most_days: None })
        .map_err(|raised| io::Error::other(format!("{}: {}", raised.exception, raised.text)))?;
    let refused = match report.reading {
        CacheReading::Absent { .. } => "advisory DB not found \u{2014} run `saw db update`.".to_string(),
        CacheReading::Present(found) if !found.schema_compatible => {
            format!("advisory DB is an older format (schema {}) \u{2014} run `saw db update`.", found.schema.shown)
        }
        CacheReading::Present(found) if !found.saved_by_this_saw => {
            "this advisory database was saved by an older saw \u{2014} run `saw db update`.".to_string()
        }
        CacheReading::Present(found) if !found.integrity_ok => {
            format!("advisory DB integrity check FAILED ({}) \u{2014} run `saw db update`.", found.mismatches.join(", "))
        }
        CacheReading::Present(_) => return Ok(true),
    };
    writeln!(err, "saw scan --require-db: {refused}")?;
    Ok(false)
}
