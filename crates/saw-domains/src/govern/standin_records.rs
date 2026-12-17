//! Reads the git stand-in's records together, asking git once whether saw keeps records where
//! they lie: the kept-settings record, the told record and the fingerprint record of one command key.

use std::path::{Path, PathBuf};

use saw_engine::records::Records;
use saw_git::folder_guard::Fingerprint;
use saw_platform::env::Environment;
use saw_platform::sandbox::stores::Stores;

use super::fingerprints_read;
use super::kept_settings::{self, records_git, Recorded};

/// The texts of the stand-in's records, each none when it was not read.
#[derive(Debug, Default)]
pub struct StandinRecords {
    kept: Option<String>,
    told: Option<String>,
    fingerprint: Option<String>,
}

impl StandinRecords {
    /// Read the kept-settings and told records, and the fingerprint record of a command key, asking
    /// where they lie with the git a runner finds on PATH from saw's empty hooks folder.
    pub fn read(environment: &Environment, no_hooks: &Path, key: Option<&str>) -> StandinRecords {
        let (stores, git) = (Stores::new(environment), records_git(environment, no_hooks));
        let folder = stores.records_folder();
        let mut paths: Vec<PathBuf> = vec![kept_settings::record_path(&stores), kept_settings::told_path(&stores)];
        paths.extend(key.map(|key| fingerprints_read::record_path(&stores, key)));
        let mut texts = Records::new(&folder, &git).read_texts(&paths).into_iter().map(Result::ok);
        StandinRecords { kept: texts.next().flatten(), told: texts.next().flatten(), fingerprint: texts.next().flatten() }
    }

    /// Give what the kept-settings and told records hold for a repository.
    pub fn recorded(&self, repository: &Path) -> Recorded {
        kept_settings::recorded_from(self.kept.as_deref(), self.told.as_deref(), repository)
    }

    /// Give the fingerprint recorded for a command key when nothing it was read from changed.
    pub fn fingerprint(&self, key: &str) -> Option<Fingerprint> {
        fingerprints_read::remembered_from(self.fingerprint.as_deref()?, key)
    }
}
