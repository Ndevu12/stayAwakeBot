//! Updating the advisory database from an export a test serves: the records file and manifest
//! written, the snapshot, the time it was saved at, the refusals, and the database read back.

use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};

use saw_detect::dependencies::advisories::http_status_phrases::http_error;
use saw_detect::dependencies::advisories::iso_time::Now;
use saw_detect::dependencies::advisories::saved_at::now_iso;
use saw_detect::dependencies::advisories::{
    CacheStatus, ExportSource, PresentCache, Raised, RecordsVerification, cache_status, load_corpus, stage_ecosystem, update,
};
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::scratch::ROOT_PREFIX;

const NOW: Now = Now { utc_microseconds: 1_796_828_400_000_000, local_offset_seconds: 7200 };
const DAY_MICROSECONDS: i128 = 86_400_000_000;

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// Build a ZIP archive of stored entries. Takes each entry's name and bytes. Returns the archive.
fn stored_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let (mut archive, mut directory) = (Vec::new(), Vec::new());
    for (name, data) in entries {
        let (offset, crc, size, name_length) = (archive.len() as u32, crc32(data), data.len() as u32, name.len() as u16);
        let shared = |out: &mut Vec<u8>| {
            for value in [20u16, 0, 0, 0, 0] {
                out.extend(value.to_le_bytes());
            }
            for value in [crc, size, size] {
                out.extend(value.to_le_bytes());
            }
            out.extend(name_length.to_le_bytes());
            out.extend(0u16.to_le_bytes());
        };
        archive.extend(0x0403_4b50u32.to_le_bytes());
        shared(&mut archive);
        archive.extend(name.as_bytes());
        archive.extend(*data);
        directory.extend(0x0201_4b50u32.to_le_bytes());
        directory.extend(20u16.to_le_bytes());
        shared(&mut directory);
        for value in [0u16, 0, 0] {
            directory.extend(value.to_le_bytes());
        }
        directory.extend(0u32.to_le_bytes());
        directory.extend(offset.to_le_bytes());
        directory.extend(name.as_bytes());
    }
    let (start, length, count) = (archive.len() as u32, directory.len() as u32, entries.len() as u16);
    archive.extend(directory);
    archive.extend(0x0605_4b50u32.to_le_bytes());
    for value in [0u16, 0, count, count] {
        archive.extend(value.to_le_bytes());
    }
    archive.extend(length.to_le_bytes());
    archive.extend(start.to_le_bytes());
    archive.extend(0u16.to_le_bytes());
    archive
}

/// Serves one archive for every ecosystem and records which were asked for.
struct ServedArchive {
    archive: Vec<u8>,
    asked: RefCell<Vec<String>>,
}

impl ExportSource for ServedArchive {
    fn save_export(&self, bucket: &str, archive_path: &Path) -> Result<(), Raised> {
        self.asked.borrow_mut().push(bucket.to_string());
        fs::write(archive_path, &self.archive).map_err(|error| Raised::new("OSError", error.to_string()))
    }
}

fn served(entries: &[(&str, &[u8])]) -> ServedArchive {
    ServedArchive { archive: stored_archive(entries), asked: RefCell::new(Vec::new()) }
}

const MALWARE: &[u8] = br#"{"id": "MAL-2024-9", "affected": [{"package": {"ecosystem": "npm", "name": "evil"}, "versions": ["2.0.0", "1.0.0"]}]}"#;
const VULNERABILITY: &[u8] = br#"{"id": "GHSA-1", "aliases": ["CVE-1", 7], "affected": [{"package": {"ecosystem": "npm", "name": "caf\u00e9"}, "ranges": [{"type": "semver", "events": [{"introduced": "0"}, {"fixed": "1.2"}]}]}]}"#;

/// Refuses every export and keeps where each was to be saved.
struct Refused(RefCell<Vec<PathBuf>>);

impl ExportSource for Refused {
    fn save_export(&self, _bucket: &str, archive_path: &Path) -> Result<(), Raised> {
        fs::write(archive_path, "part of an export").unwrap();
        self.0.borrow_mut().push(archive_path.to_path_buf());
        Err(Raised::new("OSError", "the download stopped".to_string()))
    }
}

#[test]
fn an_update_writes_sorted_records_and_a_manifest_that_reads_back_verified() {
    let sandbox = Isolated::new("advisory-update-whole").unwrap();
    let cache = sandbox.root().join("advisories");
    let source = served(&[("b.json", MALWARE), ("a.json", VULNERABILITY), ("notes.txt", b"x"), ("broken.json", b"{")]);
    let mut logged = Vec::new();
    let manifest = update(&["npm".to_string()], &cache, &source, &NOW, &mut |line| logged.push(line.to_string())).unwrap();
    assert_eq!(logged, ["updating npm…"]);
    assert_eq!(source.asked.borrow().as_slice(), ["npm"]);
    let records = fs::read_to_string(cache.join("records").join("npm.jsonl")).unwrap();
    assert_eq!(
        records,
        concat!(
            r#"{"affected": [{"ecosystem": "npm", "name": "café", "ranges": [{"events": [["introduced", "0"], ["fixed", "1.2"]], "type": "SEMVER"}], "versions": []}], "aliases": ["CVE-1"], "id": "GHSA-1", "malicious": false}"#,
            "\n",
            r#"{"affected": [{"ecosystem": "npm", "name": "evil", "ranges": [], "versions": ["1.0.0", "2.0.0"]}], "aliases": [], "id": "MAL-2024-9", "malicious": true}"#,
            "\n"
        )
    );
    let entry = &manifest.ecosystems["npm"];
    assert_eq!((entry.count, entry.malicious, entry.vulnerabilities), (2, 1, 1));
    assert_eq!(entry.source, "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip");
    assert_eq!(manifest.snapshot.len(), 16);
    let written = fs::read_to_string(cache.join("manifest.json")).unwrap();
    assert!(written.starts_with("{\n  \"ecosystems\": {\n    \"npm\": {\n      \"count\": 2,"));
    assert!(written.ends_with(&format!("\"schema\": 2,\n  \"snapshot\": \"{}\"\n}}", manifest.snapshot)));
    let reading = load_corpus(&cache);
    assert!(reading.warnings.is_empty());
    assert!(matches!(reading.verification, RecordsVerification::EveryFileVerified));
    assert!(!reading.corpus.unwrap().unwrap().is_empty());
}

/// Serves an archive for one ecosystem and refuses every other.
struct OnlyOneServed(&'static str, ServedArchive);

impl ExportSource for OnlyOneServed {
    fn save_export(&self, bucket: &str, archive_path: &Path) -> Result<(), Raised> {
        if bucket == self.0 { self.1.save_export(bucket, archive_path) } else { Err(http_error(503)) }
    }
}

#[test]
fn an_update_that_stops_part_way_leaves_the_database_it_found() {
    let sandbox = Isolated::new("advisory-update-stopped").unwrap();
    let cache = sandbox.root().join("advisories");
    let both = ["npm".to_string(), "pypi".to_string()];
    update(&both, &cache, &served(&[("a.json", MALWARE)]), &NOW, &mut |_| {}).unwrap();
    let files = || {
        let mut files: Vec<_> = fs::read_dir(cache.join("records")).unwrap().map(|entry| entry.unwrap().path()).chain([cache.join("manifest.json")]).collect();
        files.sort();
        files.into_iter().map(|path| (fs::read(&path).unwrap(), path)).collect::<Vec<_>>()
    };
    let before = files();
    let refused = update(&both, &cache, &OnlyOneServed("npm", served(&[("b.json", VULNERABILITY)])), &NOW, &mut |_| {}).unwrap_err();
    assert_eq!(refused.exception, "HTTPError");
    assert_eq!(files(), before);
    let reading = load_corpus(&cache);
    assert_eq!((reading.warnings, reading.verification), (Vec::new(), RecordsVerification::EveryFileVerified));
}

/// Return the health of a database that must be there.
fn health(cache: &Path, now: &Now) -> PresentCache {
    let Ok(CacheStatus::Present(status)) = cache_status(cache, now) else { panic!("the database is present") };
    *status
}

fn days_later(days: i128) -> Now {
    Now { utc_microseconds: NOW.utc_microseconds + days * DAY_MICROSECONDS, ..NOW }
}

fn names_held(status: &PresentCache) -> Vec<String> {
    status.ecosystems.iter().map(|(ecosystem, _)| ecosystem.with_surrogates_replaced()).collect()
}

/// Rewrite a manifest as another saw could have left it.
fn rewrite_manifest(cache: &Path, from: &str, to: &str) {
    let written = fs::read_to_string(cache.join("manifest.json")).unwrap();
    assert!(written.contains(from), "{written}");
    fs::write(cache.join("manifest.json"), written.replace(from, to)).unwrap();
}

#[test]
fn an_update_of_one_ecosystem_keeps_the_others_and_their_age() {
    let sandbox = Isolated::new("advisory-update-one").unwrap();
    let cache = sandbox.root().join("advisories");
    let (npm, pypi) = (["npm".to_string()], ["pypi".to_string()]);
    update(&["npm".to_string(), "pypi".to_string()], &cache, &served(&[("a.json", MALWARE)]), &NOW, &mut |_| {}).unwrap();
    let whole = fs::read_to_string(cache.join("manifest.json")).unwrap();
    assert!(!whole.contains("saved_at"));
    update(&npm, &cache, &served(&[("a.json", VULNERABILITY)]), &days_later(40), &mut |_| {}).unwrap();
    let after_npm = health(&cache, &days_later(40));
    assert_eq!((names_held(&after_npm), after_npm.age_days, after_npm.integrity_ok), (vec!["npm".to_string(), "pypi".to_string()], Some(40), true));
    assert_eq!(load_corpus(&cache).verification, RecordsVerification::EveryFileVerified);
    update(&pypi, &cache, &served(&[("a.json", MALWARE)]), &days_later(45), &mut |_| {}).unwrap();
    let after_both = health(&cache, &days_later(45));
    assert_eq!((names_held(&after_both).len(), after_both.age_days, after_both.integrity_ok), (2, Some(5), true));
}

#[test]
fn a_kept_ecosystem_of_an_older_saw_is_still_told_as_one() {
    let sandbox = Isolated::new("advisory-update-older").unwrap();
    let cache = sandbox.root().join("advisories");
    update(&["npm".to_string(), "pypi".to_string()], &cache, &served(&[("a.json", MALWARE)]), &NOW, &mut |_| {}).unwrap();
    rewrite_manifest(&cache, "  \"filter\": 1,\n", "");
    update(&["npm".to_string()], &cache, &served(&[("a.json", MALWARE)]), &NOW, &mut |_| {}).unwrap();
    assert!(!health(&cache, &NOW).saved_by_this_saw);
    update(&["npm".to_string(), "pypi".to_string()], &cache, &served(&[("a.json", MALWARE)]), &NOW, &mut |_| {}).unwrap();
    assert!(health(&cache, &NOW).saved_by_this_saw);
}

#[test]
fn a_kept_ecosystem_that_cannot_be_relied_on_is_still_told() {
    let sandbox = Isolated::new("advisory-update-damaged").unwrap();
    let cache = sandbox.root().join("advisories");
    let both = ["npm".to_string(), "pypi".to_string()];
    update(&both, &cache, &served(&[("a.json", MALWARE)]), &NOW, &mut |_| {}).unwrap();
    fs::write(cache.join("records").join("pypi.jsonl"), b"{}\n").unwrap();
    update(&["npm".to_string()], &cache, &served(&[("a.json", MALWARE)]), &NOW, &mut |_| {}).unwrap();
    assert_eq!(health(&cache, &NOW).mismatches, ["pypi".into()]);
    rewrite_manifest(&cache, &now_iso(&NOW), "some day");
    update(&["npm".to_string()], &cache, &served(&[("a.json", MALWARE)]), &NOW, &mut |_| {}).unwrap();
    assert_eq!(health(&cache, &NOW).age_days, None);
    rewrite_manifest(&cache, "\"schema\": 2", "\"schema\": 1");
    update(&["npm".to_string()], &cache, &served(&[("a.json", MALWARE)]), &NOW, &mut |_| {}).unwrap();
    let rebuilt = health(&cache, &NOW);
    assert_eq!((names_held(&rebuilt), rebuilt.age_days), (vec!["npm".to_string()], Some(0)));
}

#[test]
fn a_database_saved_more_than_a_month_ago_is_that_many_days_old() {
    let sandbox = Isolated::new("advisory-update-age").unwrap();
    let cache = sandbox.root().join("advisories");
    update(&["pypi".to_string()], &cache, &served(&[]), &NOW, &mut |_| {}).unwrap();
    let later = Now { utc_microseconds: NOW.utc_microseconds + 31 * DAY_MICROSECONDS + 1, ..NOW };
    let Ok(CacheStatus::Present(status)) = cache_status(&cache, &later) else { panic!("the database is present") };
    assert_eq!(status.age_days, Some(31));
    assert!(status.integrity_ok);
}

#[test]
fn an_unsupported_ecosystem_or_an_archive_refused_stops_the_update() {
    let sandbox = Isolated::new("advisory-update-refusals").unwrap();
    let cache = sandbox.root().join("advisories");
    let unsupported = stage_ecosystem("hackage", &cache, &served(&[])).unwrap_err();
    assert_eq!(unsupported.exception, "ValueError");
    assert!(unsupported.text.starts_with("unsupported ecosystem: 'hackage' (supported: ['npm', 'pypi', 'cargo',"));
    let not_an_archive = ServedArchive { archive: b"not a zip".to_vec(), asked: RefCell::new(Vec::new()) };
    assert_eq!(stage_ecosystem("npm", &cache, &not_an_archive).unwrap_err().exception, "BadZipFile");
    assert!(!cache.join("records").join("npm.jsonl").exists());
}

#[test]
fn a_record_holding_a_lone_surrogate_is_refused_as_main_refuses_writing_it() {
    let sandbox = Isolated::new("advisory-update-surrogate").unwrap();
    let cache = sandbox.root().join("advisories");
    let record: &[u8] = br#"{"id": "X-\ud800\udc00\ud800", "affected": [{"package": {"name": "p"}, "versions": ["1"]}]}"#;
    let refused = stage_ecosystem("npm", &cache, &served(&[("x.json", record)])).unwrap_err();
    assert_eq!(refused.exception, "UnicodeEncodeError");
    assert!(refused.text.ends_with("surrogates not allowed"));
}

#[test]
fn the_time_saved_is_written_as_main_writes_now() {
    assert_eq!(now_iso(&NOW), "2026-12-09T17:00:00+02:00");
    assert_eq!(now_iso(&Now { utc_microseconds: 1_500, local_offset_seconds: -16_215 }), "1969-12-31T19:29:45.001500-04:30:15");
    assert_eq!(now_iso(&Now { utc_microseconds: 0, local_offset_seconds: 0 }), "1970-01-01T00:00:00+00:00");
}

#[test]
fn a_refused_download_is_worded_with_its_reason_phrase() {
    assert_eq!(http_error(404), Raised::new("HTTPError", "HTTP Error 404: Not Found"));
    assert_eq!(http_error(503).text, "HTTP Error 503: Service Unavailable");
}

#[test]
fn an_export_is_saved_in_a_run_folder_that_goes_when_the_download_stops() {
    let sandbox = Isolated::new("advisory-update-stopped-download").unwrap();
    let source = Refused(RefCell::new(Vec::new()));
    assert!(stage_ecosystem("npm", &sandbox.root().join("advisories"), &source).is_err());
    let saved = source.0.into_inner();
    let run = saved[0].ancestors().find(|folder| folder.file_name().is_some_and(|name| name.to_string_lossy().starts_with(ROOT_PREFIX)));
    assert!(run.is_some_and(|run| !run.exists()), "{saved:?}");
}

/// Update a database from several threads at once, each with an ecosystem and an export of its own.
fn update_at_once(cache: &Path, updates: &[(&str, &[u8])]) {
    std::thread::scope(|all| {
        for (ecosystem, record) in updates {
            all.spawn(|| update(&[ecosystem.to_string()], cache, &served(&[("a.json", record)]), &NOW, &mut |_| {}).unwrap());
        }
    });
}

#[test]
fn updates_at_the_same_moment_leave_a_database_that_holds_them_all() {
    let sandbox = Isolated::new("advisory-update-at-once").unwrap();
    for round in 0..40 {
        let cache = sandbox.root().join(format!("advisories-{round}"));
        update_at_once(&cache, &[("npm", MALWARE), ("npm", VULNERABILITY), ("pypi", MALWARE), ("cargo", MALWARE)]);
        let status = health(&cache, &NOW);
        assert_eq!((names_held(&status).len(), status.mismatches, status.integrity_ok), (3, Vec::new(), true), "round {round}");
    }
}

#[test]
fn a_database_read_during_updates_is_read_whole() {
    let sandbox = Isolated::new("advisory-update-while-read").unwrap();
    let cache = sandbox.root().join("advisories");
    update_at_once(&cache, &[("npm", MALWARE), ("pypi", MALWARE)]);
    std::thread::scope(|all| {
        let updating = all.spawn(|| (0..40).for_each(|round| update_at_once(&cache, &[("npm", [MALWARE, VULNERABILITY][round % 2])])));
        while !updating.is_finished() {
            let reading = load_corpus(&cache);
            assert_eq!((reading.warnings, reading.verification), (Vec::new(), RecordsVerification::EveryFileVerified));
        }
    });
}
