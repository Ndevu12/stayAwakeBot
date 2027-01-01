//! Tests for `saw db status --json` on each state a database can be in: the fields, the verdict,
//! the command to run, and the exit status the text gives.

use std::fs;
use std::path::Path;

use serde_json::{Value as Json, json};

use saw_cli::arguments::{self, Outcome};
use saw_cli::commands;
use saw_cli::commands::db::{self, DbRun};
use saw_engine::policy::advisory_update::{ExportSource, Raised};
use saw_platform::env::Environment;
use saw_platform::sandbox::Isolated;
use saw_utils::local_time::Now;

/// 2026-12-09T15:00:00Z.
const NOW: Now = Now { utc_microseconds: 1_796_828_400_000_000, local_offset_seconds: 0 };

struct NoExports;

impl ExportSource for NoExports {
    fn save_export(&self, bucket: &str, _: &Path) -> Result<(), Raised> {
        Err(Raised::new("URLError", format!("no export for {bucket}")))
    }
}

fn run(folder: &Path, extra: &[&str], json: bool) -> (Json, u8) {
    let mut argv: Vec<String> = ["db", "status", "--cache-dir"].iter().map(|word| word.to_string()).collect();
    argv.push(folder.display().to_string());
    argv.extend(extra.iter().map(|word| word.to_string()));
    if json {
        argv.push("--json".into());
    }
    let Ok(Outcome::Run(parsed)) = arguments::parse(&commands::root(), &argv) else { panic!("refused: {argv:?}") };
    let environment = Environment::default();
    let needs = DbRun { environment: &environment, now: NOW, exports: &NoExports, output_is_terminal: false, error_is_terminal: false };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = db::run(&parsed, &needs, &mut out, &mut err);
    (if json { serde_json::from_slice(&out).unwrap() } else { Json::Null }, status)
}

fn database(isolated: &Isolated, name: &str, manifest: Json, records: Option<&str>) -> std::path::PathBuf {
    let folder = isolated.folder(name).unwrap();
    fs::write(folder.join("manifest.json"), manifest.to_string()).unwrap();
    if let Some(records) = records {
        fs::create_dir_all(folder.join("records")).unwrap();
        fs::write(folder.join("records").join("npm.jsonl"), records).unwrap();
    }
    folder
}

fn manifest(schema: i64, filter: i64, generated_at: &str, sha256: &str) -> Json {
    json!({"schema": schema, "filter": filter, "snapshot": "abcd", "generated_at": generated_at,
           "ecosystems": {"npm": {"count": 3, "malicious": 1, "vulnerabilities": 2, "sha256": sha256}}})
}

fn assert_state(folder: &Path, extra: &[&str], verdict: &str, update: bool) -> Json {
    let (document, status) = run(folder, extra, true);
    assert_eq!(document["verdict"], verdict, "{document}");
    assert_eq!(document["run"], if update { json!("saw db update") } else { Json::Null });
    assert_eq!(status, run(folder, extra, false).1);
    document
}

#[test]
fn every_state_of_the_database_reads_as_json() {
    let isolated = Isolated::new("db-status-json").unwrap();
    let fresh = database(&isolated, "fresh", manifest(2, 1, "2026-12-09T10:00:00+00:00", ""), None);
    let document = assert_state(&fresh, &["--max-age-days", "1", "--require-snapshot", "abcd"], "fresh", false);
    assert_eq!(document["ecosystems"], json!({"npm": {"count": 3, "malicious": 1, "vulnerabilities": 2}}));
    assert_eq!([&document["age_days"], &document["total_malicious"], &document["integrity_ok"]], [&json!(0), &json!(1), &json!(true)]);
    let stale = database(&isolated, "stale", manifest(2, 1, "2026-10-01T10:00:00+00:00", ""), None);
    assert_eq!(assert_state(&stale, &["--max-age-days", "30"], "stale", true)["age_days"], 69);
    assert_state(&stale, &["--require-snapshot", "other"], "snapshot-differs", false);
    let missing = isolated.root().join("missing");
    assert_eq!(assert_state(&missing, &[], "absent", true), json!({"present": false, "cache_dir": missing.display().to_string(), "verdict": "absent", "run": "saw db update"}));
    let partial = database(&isolated, "partial", manifest(2, 1, "2026-12-09T10:00:00+00:00", "ab"), None);
    assert_eq!(assert_state(&partial, &[], "integrity-failed", true)["mismatches"], json!(["npm"]));
    let corrupt = database(&isolated, "corrupt", manifest(2, 1, "2026-12-09T10:00:00+00:00", "ab"), Some("{}\n"));
    assert_state(&corrupt, &[], "integrity-failed", true);
    let older_format = database(&isolated, "older-format", manifest(1, 1, "2026-12-09T10:00:00+00:00", "ab"), None);
    assert_eq!(assert_state(&older_format, &[], "older-format", true)["mismatches"], json!([]));
    let older_saw = database(&isolated, "older-saw", manifest(2, 0, "2026-12-09T10:00:00+00:00", ""), None);
    assert_eq!(assert_state(&older_saw, &[], "older-saw", true)["saved_by_this_saw"], false);
    let legacy = database(&isolated, "legacy", json!({"schema": 2, "filter": 1, "ecosystems": {}}), None);
    let document = assert_state(&legacy, &["--max-age-days", "3"], "age-unknown", true);
    assert_eq!([&document["snapshot"], &document["generated_at"], &document["age_days"]], [&Json::Null, &Json::Null, &Json::Null]);
}
