//! Reports the health of the advisory database as main's `cache_status` does: whether it is there,
//! its layout, snapshot, age and counts, and which records files no longer match their digests.

use std::path::{Path, PathBuf};

use saw_platform::files::turns::turn_to_read;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::numbers::UnboundedInt;

use super::database::turn_file;
use super::iso_time::{Now, age_days};
use super::manifest::{count_of, ecosystems, is_schema_compatible, read_manifest, saved_by_this_saw};
use super::raised::Raised;
use super::records_file::{RecordsFile, digest_and_rewind};

/// The counts the manifest gives one ecosystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcosystemCounts {
    pub count: UnboundedInt,
    pub malicious: UnboundedInt,
    pub vulnerabilities: UnboundedInt,
}

/// The health of a database whose manifest could be read. Each field holds what main's report
/// holds under the same name; `schema`, `snapshot` and `generated_at` are the manifest's own
/// values, null when absent.
#[derive(Debug, Clone, PartialEq)]
pub struct PresentCache {
    pub cache_dir: PathBuf,
    pub schema: Value,
    pub schema_compatible: bool,
    pub saved_by_this_saw: bool,
    pub snapshot: Value,
    pub generated_at: Value,
    pub age_days: Option<i64>,
    pub ecosystems: Vec<(SurrogateText, EcosystemCounts)>,
    pub total_malicious: UnboundedInt,
    pub total_vulnerabilities: UnboundedInt,
    pub integrity_ok: bool,
    pub mismatches: Vec<SurrogateText>,
}

/// The health of the advisory database.
#[derive(Debug, Clone, PartialEq)]
pub enum CacheStatus {
    /// No manifest, or one that is unreadable, not JSON or not an object.
    Absent { cache_dir: PathBuf },
    Present(Box<PresentCache>),
}

/// Tell how many whole days old the database in a folder is, None without one or without a date.
pub fn database_age(cache_dir: &Path, now: &Now) -> Result<Option<i64>, Raised> {
    let manifest = read_manifest(&cache_dir.join("manifest.json"))?;
    Ok(manifest.and_then(|manifest| age_days(&manifest.get("generated_at").unwrap_or(Value::Null), now)))
}

/// Report the health of a database folder. Takes the folder and now. Returns the report, or the
/// exception main raises on a manifest or records file name it cannot read.
pub fn cache_status(cache_dir: &Path, now: &Now) -> Result<CacheStatus, Raised> {
    let _turn = turn_to_read(&turn_file(cache_dir));
    let Some(manifest) = read_manifest(&cache_dir.join("manifest.json"))? else {
        return Ok(CacheStatus::Absent { cache_dir: cache_dir.to_path_buf() });
    };
    let listed = ecosystems(&manifest);
    let schema_compatible = is_schema_compatible(&manifest);
    let mut mismatches = Vec::new();
    if schema_compatible {
        for (ecosystem, entry) in &listed {
            let Some(expected) = entry.get("sha256").filter(Value::is_truthy) else { continue };
            let digest = RecordsFile::of(cache_dir, ecosystem).open()?.and_then(|mut file| digest_and_rewind(&mut file));
            if digest.is_none_or(|digest| expected.as_text() != Some(digest.as_str())) {
                mismatches.push(ecosystem.clone());
            }
        }
    }
    let field = |key: &str| manifest.get(key).unwrap_or(Value::Null);
    let counts: Vec<(SurrogateText, EcosystemCounts)> = listed
        .iter()
        .map(|(ecosystem, entry)| {
            let count = |key: &str| count_of(entry.get(key));
            (ecosystem.clone(), EcosystemCounts { count: count("count"), malicious: count("malicious"), vulnerabilities: count("vulnerabilities") })
        })
        .collect();
    let total = |pick: fn(&EcosystemCounts) -> &UnboundedInt| counts.iter().fold(UnboundedInt::default(), |sum, (_, counted)| sum.plus(pick(counted)));
    Ok(CacheStatus::Present(Box::new(PresentCache {
        cache_dir: cache_dir.to_path_buf(),
        schema: field("schema"),
        schema_compatible,
        saved_by_this_saw: schema_compatible && saved_by_this_saw(&manifest),
        snapshot: field("snapshot"),
        generated_at: field("generated_at"),
        age_days: age_days(&field("generated_at"), now),
        total_malicious: total(|counted| &counted.malicious),
        total_vulnerabilities: total(|counted| &counted.vulnerabilities),
        ecosystems: counts,
        integrity_ok: schema_compatible && mismatches.is_empty(),
        mismatches,
    })))
}
