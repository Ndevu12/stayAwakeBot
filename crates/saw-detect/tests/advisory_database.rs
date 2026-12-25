//! Reading the advisory database: the index a folder loads to, the warnings it gives, its health
//! report and the store that loads it once.

use std::fs;
use std::path::Path;

use sha2::{Digest, Sha256};

use saw_detect::dependencies::advisories::iso_time::{Now, age_days};
use saw_detect::dependencies::advisories::store::AdvisoryStore;
use saw_detect::dependencies::advisories::{
    AdvisoryCorpus, CacheStatus, PackageKey, RecordsVerification, UnverifiedRecordsFile, WhyUnverified, cache_status, load_corpus,
};
use saw_detect::signatures::Signature;
use saw_platform::sandbox::Isolated;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::loads;

const NOW: Now = Now { utc_microseconds: 1_796_828_400_000_000, local_offset_seconds: 7200 };

fn text(written: &str) -> SurrogateText {
    SurrogateText::Text(written.to_string())
}

fn key(name: &str) -> PackageKey {
    PackageKey { ecosystem: text("npm"), name: text(name) }
}

fn write_database(folder: &Path, records: &str, manifest_fields: &str) {
    fs::create_dir_all(folder.join("records")).unwrap();
    fs::write(folder.join("records").join("npm.jsonl"), records).unwrap();
    let digest: String = Sha256::digest(records.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect();
    let manifest = format!(
        r#"{{"schema": 2, "generated_at": "2026-12-01T15:00:00+00:00", {manifest_fields}
            "ecosystems": {{"npm": {{"sha256": "{digest}", "malicious": 1, "vulnerabilities": 2}}}}}}"#
    );
    fs::write(folder.join("manifest.json"), manifest).unwrap();
}

const RECORDS: &str = concat!(
    r#"{"id": "MAL-2024-1", "malicious": true, "affected": [{"ecosystem": "npm", "name": "evil", "versions": ["1.0.0"]}]}"#,
    "\n",
    r#"{"id": "GHSA-all", "malicious": false, "affected": [{"ecosystem": "npm", "name": "every", "ranges": [{"type": "SEMVER", "events": [["introduced", "0"]]}]}]}"#,
    "\n",
    r#"{"id": "MAL-2026-5187", "affected": [{"ecosystem": "npm", "name": "retired", "versions": ["1"]}]}"#,
    "\n",
);

#[test]
fn a_folder_without_a_database_loads_nothing_and_reports_it_absent() {
    let sandbox = Isolated::new("advisories-missing").unwrap();
    let reading = load_corpus(sandbox.root());
    assert!(reading.warnings.is_empty());
    assert!(matches!(reading.corpus, Ok(None)));
    assert!(matches!(cache_status(sandbox.root(), &NOW), Ok(CacheStatus::Absent { .. })));
}

#[test]
fn a_whole_database_indexes_bounded_and_whole_package_advisories() {
    let sandbox = Isolated::new("advisories-whole").unwrap();
    write_database(sandbox.root(), RECORDS, r#""filter": 1,"#);
    let reading = load_corpus(sandbox.root());
    assert!(reading.warnings.is_empty());
    let corpus = reading.corpus.unwrap().unwrap();
    assert_eq!(corpus.bounded(&key("evil"))[0].record.id, text("MAL-2024-1"));
    assert!(corpus.bounded(&key("evil"))[0].record.affected.is_empty());
    assert_eq!(corpus.whole_package(&key("every"))[0].id, text("GHSA-all"));
    assert!(corpus.bounded(&key("every")).is_empty());
    assert_eq!(corpus.bounded(&key("retired")).len(), 1);
    assert_eq!(corpus.bounded(&key("evil"))[0].record.severity, "medium");
}

#[test]
fn a_database_saved_by_an_older_saw_drops_the_withdrawn_advisory_and_warns() {
    let sandbox = Isolated::new("advisories-older").unwrap();
    write_database(sandbox.root(), RECORDS, "");
    let reading = load_corpus(sandbox.root());
    assert_eq!(reading.warnings.len(), 1);
    assert!(reading.warnings[0].contains("saved by an older saw"));
    let corpus = reading.corpus.unwrap().unwrap();
    assert!(corpus.bounded(&key("retired")).is_empty());
    assert_eq!(corpus.bounded(&key("evil")).len(), 1);
}

#[test]
fn records_that_differ_from_their_digest_are_ignored_with_a_warning() {
    let sandbox = Isolated::new("advisories-tampered").unwrap();
    write_database(sandbox.root(), RECORDS, r#""filter": 1,"#);
    let added = r#"{"id": "MAL-X", "affected": [{"ecosystem": "npm", "name": "added", "versions": ["1"]}]}"#;
    fs::write(sandbox.root().join("records").join("npm.jsonl"), format!("{RECORDS}{added}\n")).unwrap();
    let reading = load_corpus(sandbox.root());
    assert_eq!(reading.warnings.len(), 1);
    assert!(reading.warnings[0].contains("integrity check FAILED for npm (npm.jsonl)"));
    assert_eq!(reading.verification, unverified("npm", WhyUnverified::DiffersFromItsDigest));
    assert!(reading.corpus.unwrap().unwrap().is_empty());
    let Ok(CacheStatus::Present(status)) = cache_status(sandbox.root(), &NOW) else { panic!("the database is present") };
    assert!(!status.integrity_ok);
    assert_eq!(status.mismatches, vec![text("npm")]);
    assert_eq!(status.age_days, Some(8));
    assert_eq!(status.total_vulnerabilities.decimal_text(), "2");
}

#[test]
fn a_record_main_cannot_read_stops_the_reading_with_mains_exception() {
    let sandbox = Isolated::new("advisories-hostile").unwrap();
    write_database(sandbox.root(), "{\"id\": \"X\", \"affected\": 5}\n", r#""filter": 1,"#);
    let failure = load_corpus(sandbox.root()).corpus.unwrap_err();
    assert_eq!((failure.exception.as_str(), failure.text.as_str()), ("TypeError", "'int' object is not iterable"));
}

#[test]
fn an_older_format_is_not_read_and_says_so() {
    let sandbox = Isolated::new("advisories-schema").unwrap();
    write_database(sandbox.root(), RECORDS, r#""filter": 1, "schema": 1,"#);
    let reading = load_corpus(sandbox.root());
    assert!(matches!(reading.corpus, Ok(None)));
    assert!(reading.warnings[0].contains("older format (schema 1;"));
}

#[test]
fn the_age_counts_whole_days_and_reads_a_time_without_an_offset_as_local() {
    let age = |written: &str| age_days(&Value::text(text(written)), &NOW);
    assert_eq!(age("2026-12-09T15:00:00+00:00"), Some(0));
    assert_eq!(age("2026-12-08T15:00:01+00:00"), Some(0));
    assert_eq!(age("2026-12-08T15:00:00Z"), Some(1));
    assert_eq!(age("2026-12-08T17:00:00"), Some(1));
    assert_eq!(age("2026-12-08T17:00:01"), Some(0));
    assert_eq!(age("not a time"), None);
    assert_eq!(age_days(&Value::Null, &NOW), None);
}

fn store_counting_loads(signatures_json: &str) -> (AdvisoryStore, std::rc::Rc<std::cell::Cell<usize>>) {
    let Value::List(entries) = loads(signatures_json).unwrap() else { panic!("a list") };
    let signatures: Vec<Signature> = entries.iter().map(Signature::new).collect();
    let loads_seen = std::rc::Rc::new(std::cell::Cell::new(0));
    let counted = std::rc::Rc::clone(&loads_seen);
    let loader = Box::new(move || {
        counted.set(counted.get() + 1);
        Ok(Some(std::rc::Rc::new(AdvisoryCorpus::default())))
    });
    let reporter = Box::new(|| Ok(CacheStatus::Absent { cache_dir: Path::new("unused").to_path_buf() }));
    (AdvisoryStore::new(&signatures, loader, reporter).unwrap(), loads_seen)
}

#[test]
fn a_store_with_known_bad_packages_is_not_empty_without_loading_the_database() {
    let (mut store, loads_seen) = store_counting_loads(r#"[{"id": "known", "known_bad": [" left@1 ", "bare"]}, {"id": "all", "corpus": true}]"#);
    assert!(store.seeded(&text("left@1")).is_some());
    assert!(store.seeded(&text("bare")).is_none());
    assert!(store.corpus_signature().is_some());
    assert!(store.vulnerability_signature().is_none());
    assert!(!store.is_empty().unwrap());
    assert_eq!(loads_seen.get(), 0);
}

#[test]
fn a_store_loads_the_database_once_however_often_it_is_asked() {
    let (mut store, loads_seen) = store_counting_loads(r#"[{"id": "all", "corpus": true}]"#);
    assert!(store.is_empty().unwrap());
    assert!(store.is_empty().unwrap());
    assert!(store.corpus().unwrap().is_some());
    assert_eq!(loads_seen.get(), 1);
}

fn unverified(ecosystem: &str, why: WhyUnverified) -> RecordsVerification {
    RecordsVerification::NotEveryFileVerified(vec![UnverifiedRecordsFile { ecosystem: text(ecosystem), why }])
}

#[test]
fn every_records_file_is_verified_only_when_each_matches_its_digest() {
    let sandbox = Isolated::new("advisories-verified").unwrap();
    assert_eq!(load_corpus(sandbox.root()).verification, RecordsVerification::NoIndexBuilt);
    write_database(sandbox.root(), RECORDS, r#""filter": 1,"#);
    let reading = load_corpus(sandbox.root());
    assert!(reading.verification.is_every_file_verified());
    assert!(reading.warnings.is_empty());
}

#[test]
fn a_records_file_without_a_digest_is_loaded_but_not_verified() {
    let sandbox = Isolated::new("advisories-no-digest").unwrap();
    write_database(sandbox.root(), RECORDS, r#""filter": 1,"#);
    fs::write(sandbox.root().join("manifest.json"), r#"{"schema": 2, "filter": 1, "ecosystems": {"npm": {"count": 3}}}"#).unwrap();
    let reading = load_corpus(sandbox.root());
    assert!(reading.warnings.is_empty());
    assert_eq!(reading.verification, unverified("npm", WhyUnverified::LoadedWithoutADigest));
    assert_eq!(reading.corpus.unwrap().unwrap().bounded(&key("evil")).len(), 1);
}

#[cfg(unix)]
#[test]
fn a_pipe_in_place_of_a_records_file_is_skipped_with_the_integrity_warning() {
    let sandbox = Isolated::new("advisories-records-pipe").unwrap();
    write_database(sandbox.root(), RECORDS, r#""filter": 1,"#);
    fs::remove_file(sandbox.root().join("records").join("npm.jsonl")).unwrap();
    sandbox.pipe("records/npm.jsonl").unwrap();
    let reading = load_corpus(sandbox.root());
    assert_eq!(reading.warnings.len(), 1);
    assert!(reading.warnings[0].contains("integrity check FAILED for npm (npm.jsonl)"));
    assert_eq!(reading.verification, unverified("npm", WhyUnverified::CouldNotBeRead));
    assert!(reading.corpus.unwrap().unwrap().is_empty());
    let Ok(CacheStatus::Present(status)) = cache_status(sandbox.root(), &NOW) else { panic!("the database is present") };
    assert_eq!(status.mismatches, vec![text("npm")]);
}

#[cfg(unix)]
#[test]
fn a_pipe_in_place_of_the_manifest_reads_as_no_database() {
    let sandbox = Isolated::new("advisories-manifest-pipe").unwrap();
    write_database(sandbox.root(), RECORDS, r#""filter": 1,"#);
    fs::remove_file(sandbox.root().join("manifest.json")).unwrap();
    sandbox.pipe("manifest.json").unwrap();
    let reading = load_corpus(sandbox.root());
    assert!(matches!(reading.corpus, Ok(None)));
    assert_eq!(reading.verification, RecordsVerification::NoIndexBuilt);
    assert!(matches!(cache_status(sandbox.root(), &NOW), Ok(CacheStatus::Absent { .. })));
}

#[test]
fn the_index_keys_each_advisory_by_the_package_type_its_ecosystem_names() {
    let raw = loads(r#"{"id": "MAL-1", "affected": [{"package": {"ecosystem": "PyPI:extra", "name": "x"}, "versions": ["1"]}]}"#).expect("json");
    let record = saw_detect::dependencies::advisories::osv_reading::parse_osv_record(&raw).expect("no error").expect("a record");
    let index = AdvisoryCorpus::from_records([record]).expect("no error");
    assert_eq!(index.bounded(&PackageKey { ecosystem: text("pypi"), name: text("x") }).len(), 1);
    assert!(index.bounded(&PackageKey { ecosystem: text("PyPI:extra"), name: text("x") }).is_empty());
}
