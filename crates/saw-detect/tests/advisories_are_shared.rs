//! Tests that the workers of a run load the advisory database once between them.

use std::cell::RefCell;
use std::fs;
use std::path::Path;
use std::rc::Rc;
use std::thread;

use saw_detect::dependencies::advisories::SharedAdvisories;
use saw_detect::dependencies::advisories::iso_time::Now;
use saw_detect::signatures::Signature;
use saw_platform::sandbox::Isolated;
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;

const NOW: Now = Now { utc_microseconds: 1_796_828_400_000_000, local_offset_seconds: 0 };
const RECORD: &str = r#"{"id": "MAL-1", "affected": [{"ecosystem": "npm", "name": "evil", "versions": ["1"]}]}"#;

fn write_database(folder: &Path, record: &str) {
    fs::create_dir_all(folder.join("records")).unwrap();
    fs::write(folder.join("records").join("npm.jsonl"), record).unwrap();
    fs::write(folder.join("manifest.json"), r#"{"schema": 2, "generated_at": "2026-12-01T15:00:00+00:00", "ecosystems": {"npm": {}}}"#).unwrap();
}

/// Ask a store of its own whether the database is empty, and give the address of what it loaded and the warnings it gave.
fn asked(shared: &std::sync::Arc<SharedAdvisories>) -> (Result<usize, String>, Vec<String>) {
    let warnings = Rc::new(RefCell::new(Vec::new()));
    let kept = Rc::clone(&warnings);
    let Value::List(entries) = loads(r#"[{"id": "all", "corpus": true, "advisory_corpus": true}]"#).unwrap() else { panic!("a list") };
    let signatures: Vec<Signature> = entries.iter().map(Signature::new).collect();
    let mut store = shared.stores(Rc::new(move |warning| kept.borrow_mut().push(warning.to_string())))(&signatures).unwrap();
    let loaded = store.corpus().map(|corpus| std::ptr::from_ref(corpus.expect("a database")).addr()).map_err(|error| error.exception);
    let said = warnings.borrow().clone();
    (loaded, said)
}

#[test]
fn every_worker_matches_against_the_one_loaded_database_and_its_warning_is_given_once() {
    let sandbox = Isolated::new("shared-advisories").unwrap();
    write_database(sandbox.root(), RECORD);
    let shared = SharedAdvisories::in_folder(sandbox.root().to_path_buf(), NOW);
    let answers: Vec<_> = thread::scope(|scope| {
        let workers: Vec<_> = (0..8).map(|_| scope.spawn(|| asked(&shared))).collect();
        workers.into_iter().map(|worker| worker.join().unwrap()).collect()
    });
    assert!(answers.iter().all(|(loaded, _)| loaded.is_ok() && *loaded == answers[0].0), "{answers:?}");
    let warnings: Vec<&String> = answers.iter().flat_map(|(_, said)| said).collect();
    assert!(warnings.len() == 1 && warnings[0].contains("saved by an older saw"), "{warnings:?}");
}

#[test]
fn a_database_that_cannot_be_read_stops_each_store_that_asks_and_is_read_again_once_repaired() {
    let sandbox = Isolated::new("shared-advisories-broken").unwrap();
    write_database(sandbox.root(), r#"{"id": "X", "affected": 5}"#);
    let shared = SharedAdvisories::in_folder(sandbox.root().to_path_buf(), NOW);
    assert_eq!(asked(&shared).0, Err("TypeError".to_string()));
    assert_eq!(asked(&shared).0, Err("TypeError".to_string()));
    fs::write(sandbox.root().join("records").join("npm.jsonl"), RECORD).unwrap();
    assert!(asked(&shared).0.is_ok());
}

#[test]
fn a_store_tells_how_old_the_database_is() {
    let sandbox = Isolated::new("shared-advisories-age").unwrap();
    let Value::List(entries) = loads(r#"[{"id": "all", "advisory_corpus": true}]"#).unwrap() else { panic!("a list") };
    let signatures: Vec<Signature> = entries.iter().map(Signature::new).collect();
    let shared = SharedAdvisories::in_folder(sandbox.root().to_path_buf(), NOW);
    let age = |served: &[Signature]| shared.stores(Rc::new(|_| {}))(served).unwrap().database_age();
    assert_eq!(age(&signatures), Ok(None));
    write_database(sandbox.root(), RECORD);
    assert_eq!(age(&signatures), Ok(Some(8)));
    assert_eq!(age(&[]), Ok(None));
}
