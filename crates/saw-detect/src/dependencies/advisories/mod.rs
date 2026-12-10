//! Reads the offline advisory database exactly as main reads it: its manifest, its records files
//! and their digests, the records themselves, the index of advisories by package, and the health
//! report of the whole database.

mod calendar;
pub mod corpus;
pub mod iso_time;
pub mod loading;
pub mod lookups;
mod manifest;
pub mod matching;
pub mod osv;
pub mod osv_reading;
pub mod raised;
mod records_file;
pub mod status;
mod stored_record;
pub mod store;
pub mod values;
pub mod verification;

pub use corpus::{AdvisoryCorpus, BoundedAdvisory, CorpusBuilder, PackageKey};
pub use loading::{CorpusReading, load_corpus};
pub use lookups::Advisory;
pub use matching::AdvisoryMatch;
pub use osv::{AffectedVersions, OsvAffected, OsvRange, OsvRecord};
pub use raised::Raised;
pub use status::{CacheStatus, EcosystemCounts, PresentCache, cache_status};
pub use verification::{RecordsVerification, UnverifiedRecordsFile, WhyUnverified};
