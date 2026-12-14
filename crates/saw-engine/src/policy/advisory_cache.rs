//! The offline advisory database as `saw db status` reports it: where it is, how healthy it is, and
//! what stands against relying on it, as main's `cache_status` and `run_status` decide.

use std::path::{Path, PathBuf};

use saw_detect::dependencies::advisories::values::{shown, text_of};
use saw_detect::dependencies::advisories::{CacheStatus, PresentCache, Raised, cache_status};
use saw_model::advisory_cache::{CacheHealth, CacheProblem, CacheReading, CacheVerdict, EcosystemTally, ManifestField};
use saw_platform::env::Environment;
use saw_platform::sandbox::paths::tidy;
use saw_platform::sandbox::stores::Stores;
use saw_utils::data_value::Value;
use saw_utils::local_time::Now;
use saw_utils::numbers::UnboundedInt;

const ABSENT: u8 = 1;
const UNUSABLE: u8 = 2;
const NOT_AS_REQUIRED: u8 = 3;

/// What the operator requires of the database, from the command line.
#[derive(Debug, Clone, Copy, Default)]
pub struct CacheRequirements<'a> {
    /// The snapshot the database must hold.
    pub snapshot: Option<&'a str>,
    /// The most days old the database may be.
    pub most_days: Option<&'a UnboundedInt>,
}

/// The database's health and every reason it cannot be relied on.
#[derive(Debug, Clone, PartialEq)]
pub struct CacheReport {
    pub reading: CacheReading,
    pub problems: Vec<CacheProblem>,
}

impl CacheReport {
    /// Return the exit status main ends `saw db status` with for this report.
    pub fn exit_status(&self) -> u8 {
        let unusable = |problem: &CacheProblem| matches!(problem, CacheProblem::OlderFormat { .. } | CacheProblem::SavedByOlderSaw | CacheProblem::IntegrityFailed);
        match &self.reading {
            CacheReading::Absent { .. } => ABSENT,
            CacheReading::Present(_) if self.problems.iter().any(unusable) => UNUSABLE,
            CacheReading::Present(_) if !self.problems.is_empty() => NOT_AS_REQUIRED,
            CacheReading::Present(_) => 0,
        }
    }

    /// Return the overall verdict: absent, the first problem in main's order, or fresh.
    pub fn verdict(&self) -> CacheVerdict {
        if matches!(self.reading, CacheReading::Absent { .. }) {
            return CacheVerdict::Absent;
        }
        self.problems.first().map_or(CacheVerdict::Fresh, |problem| match problem {
            CacheProblem::OlderFormat { .. } => CacheVerdict::OlderFormat,
            CacheProblem::SavedByOlderSaw => CacheVerdict::SavedByOlderSaw,
            CacheProblem::IntegrityFailed => CacheVerdict::IntegrityFailed,
            CacheProblem::SnapshotDiffers { .. } => CacheVerdict::SnapshotDiffers,
            CacheProblem::AgeUnknown => CacheVerdict::AgeUnknown,
            CacheProblem::TooOld { .. } => CacheVerdict::Stale,
        })
    }

    /// Tell whether `saw db update` puts the database right: it is absent, or has a problem other
    /// than a snapshot the operator pinned.
    pub fn update_needed(&self) -> bool {
        matches!(self.reading, CacheReading::Absent { .. }) || self.problems.iter().any(|problem| !matches!(problem, CacheProblem::SnapshotDiffers { .. }))
    }
}

/// Name the advisory database folder as main does. Takes the environment and the folder named on
/// the command line. Returns the folder.
pub fn advisory_cache_folder(environment: &Environment, named: Option<&str>) -> PathBuf {
    match named.filter(|named| !named.is_empty()) {
        Some(named) => PathBuf::from(named),
        None => Stores::new(environment).advisories(),
    }
}

/// Write a folder as main prints a path. Takes the folder. Returns the text.
pub fn folder_text(folder: &Path) -> String {
    tidy(folder.to_path_buf()).to_string_lossy().into_owned()
}

/// Read the database in a folder and judge it against what the operator requires. Takes the folder,
/// now and the requirements. Returns the report, or the exception main raises on a manifest it
/// cannot read.
pub fn advisory_cache_report(folder: &Path, now: &Now, required: CacheRequirements) -> Result<CacheReport, Raised> {
    match cache_status(folder, now)? {
        CacheStatus::Absent { cache_dir } => Ok(CacheReport { reading: CacheReading::Absent { folder: folder_text(&cache_dir) }, problems: Vec::new() }),
        CacheStatus::Present(present) => Ok(CacheReport { problems: problems_of(&present, required), reading: CacheReading::Present(Box::new(health_of(&present))) }),
    }
}

fn python_str(value: &Value) -> String {
    shown(&text_of(value))
}

fn field(value: &Value) -> ManifestField {
    ManifestField { value: value.clone(), shown: python_str(value) }
}

fn health_of(present: &PresentCache) -> CacheHealth {
    CacheHealth {
        folder: folder_text(&present.cache_dir),
        schema: field(&present.schema),
        schema_compatible: present.schema_compatible,
        saved_by_this_saw: present.saved_by_this_saw,
        snapshot: field(&present.snapshot),
        generated_at: field(&present.generated_at),
        age_days: present.age_days,
        integrity_ok: present.integrity_ok,
        mismatches: present.mismatches.iter().map(shown).collect(),
        total_malicious: present.total_malicious.clone(),
        total_vulnerabilities: present.total_vulnerabilities.clone(),
        ecosystems: present
            .ecosystems
            .iter()
            .map(|(ecosystem, counts)| EcosystemTally {
                ecosystem: shown(ecosystem),
                count: counts.count.clone(),
                malicious: counts.malicious.clone(),
                vulnerabilities: counts.vulnerabilities.clone(),
            })
            .collect(),
    }
}

fn problems_of(present: &PresentCache, required: CacheRequirements) -> Vec<CacheProblem> {
    let mut problems = Vec::new();
    if !present.schema_compatible {
        problems.push(CacheProblem::OlderFormat { schema: python_str(&present.schema) });
    } else if !present.saved_by_this_saw {
        problems.push(CacheProblem::SavedByOlderSaw);
    } else if !present.integrity_ok {
        problems.push(CacheProblem::IntegrityFailed);
    }
    if let Some(snapshot) = required.snapshot.filter(|snapshot| !snapshot.is_empty())
        && present.snapshot.as_text() != Some(snapshot)
    {
        problems.push(CacheProblem::SnapshotDiffers { snapshot: python_str(&present.snapshot), required: snapshot.to_string() });
    }
    if let Some(most) = required.most_days {
        match present.age_days {
            None => problems.push(CacheProblem::AgeUnknown),
            Some(age) if older_than(age, most) => problems.push(CacheProblem::TooOld { age_days: age, most_days: most.decimal_text() }),
            Some(_) => {}
        }
    }
    problems
}

fn older_than(age: i64, most: &UnboundedInt) -> bool {
    match most.to_i64() {
        Some(most) => age > most,
        None => most.is_negative(),
    }
}
