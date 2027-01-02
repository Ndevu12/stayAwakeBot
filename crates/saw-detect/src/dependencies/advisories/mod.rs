//! Reads the offline advisory database exactly as main reads it: its manifest, its records files
//! and their digests, the records themselves, the index of advisories by package, and the health
//! report of the whole database. It also updates the database from OSV's exports, as `saw db update`
//! does on main.

mod calendar;
pub mod corpus;
pub mod database;
pub mod export_archive;
pub mod export_download;
pub mod http_status_phrases;
pub mod iso_time;
mod kept_ecosystems;
pub mod loading;
pub mod lookups;
mod manifest;
pub mod manifest_writing;
pub mod matching;
pub mod osv;
pub mod osv_reading;
pub mod raised;
mod records_file;
pub mod saved_at;
pub mod status;
pub mod shared;
mod stored_line;
mod stored_record;
pub mod stored_writing;
pub mod store;
pub mod values;
pub mod verification;

pub use database::{EcosystemUpdate, StagedEcosystem, put_in_place, stage_ecosystem, update};
pub use export_download::{ExportSource, OsvExports};
pub use manifest_writing::{Manifest, ManifestEntry, snapshot_digest, staged_manifest};
pub use corpus::{AdvisoryCorpus, BoundedAdvisory, CorpusBuilder, PackageAdvisories, PackageKey};
pub use loading::{CorpusReading, load_corpus};
pub use lookups::Advisory;
pub use matching::AdvisoryMatch;
pub use osv::{AffectedVersions, OsvAffected, OsvRange, OsvRecord};
pub use raised::Raised;
pub use shared::SharedAdvisories;
pub use status::{CacheStatus, EcosystemCounts, PresentCache, cache_status};
pub use verification::{RecordsVerification, UnverifiedRecordsFile, WhyUnverified};
