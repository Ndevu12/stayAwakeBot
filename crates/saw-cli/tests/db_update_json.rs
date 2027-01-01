//! Tests for `saw db update --json` on each outcome: every ecosystem written, one refused by the
//! host, an ecosystem saw cannot update, and every ecosystem refused.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde_json::{Value as Json, json};

use saw_cli::arguments::{self, Outcome};
use saw_cli::commands;
use saw_cli::commands::db::{self, DbRun};
use saw_engine::policy::advisory_update::{ExportSource, Raised, refused_download};
use saw_platform::env::Environment;
use saw_platform::sandbox::Isolated;
use saw_utils::local_time::Now;
use saw_utils::shell_words::quote;

const NOW: Now = Now { utc_microseconds: 1_796_828_400_000_000, local_offset_seconds: 0 };
/// A ZIP archive with no entries.
const EMPTY_ARCHIVE: [u8; 22] = [0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// Serves an empty export for each ecosystem, or refuses one with the status given for it.
struct Exports(BTreeMap<&'static str, u16>);

impl ExportSource for Exports {
    fn save_export(&self, bucket: &str, archive_path: &Path) -> Result<(), Raised> {
        match self.0.get(bucket) {
            Some(status) => Err(refused_download(*status)),
            None => fs::write(archive_path, EMPTY_ARCHIVE).map_err(|error| Raised::new("OSError", error.to_string())),
        }
    }
}

fn run(folder: &Path, ecosystems: &[&str], refusals: &[(&'static str, u16)], json: bool) -> (Json, String, u8) {
    let mut argv: Vec<String> = vec!["db".into(), "update".into()];
    for ecosystem in ecosystems {
        argv.extend(["-e".to_string(), ecosystem.to_string()]);
    }
    argv.extend(["--cache-dir".to_string(), folder.display().to_string()]);
    if json {
        argv.push("--json".into());
    }
    let Ok(Outcome::Run(parsed)) = arguments::parse(&commands::root(), &argv) else { panic!("refused: {argv:?}") };
    let environment = Environment::default();
    let exports = Exports(refusals.iter().copied().collect());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = db::run(&parsed, &DbRun { environment: &environment, now: NOW, exports: &exports, output_is_terminal: false, error_is_terminal: false }, &mut out, &mut err);
    let document = if json { serde_json::from_slice(&out).unwrap() } else { Json::Null };
    (document, String::from_utf8(err).unwrap(), status)
}

fn outcome(name: &str, ecosystems: &[&str], refusals: &[(&'static str, u16)]) -> (Json, u8, String) {
    let isolated = Isolated::new(name).unwrap();
    let (document, err, status) = run(&isolated.folder("json").unwrap(), ecosystems, refusals, true);
    let (_, text_err, text_status) = run(&isolated.folder("text").unwrap(), ecosystems, refusals, false);
    assert_eq!((status, &err), (text_status, &text_err));
    let folder = isolated.root().join("json").display().to_string();
    assert_eq!(document["cache_dir"], json!(folder));
    (document, status, folder)
}

#[test]
fn every_ecosystem_written_is_updated() {
    let (document, status, _) = outcome("update-json-all", &["npm", "pypi"], &[]);
    assert_eq!(status, 0);
    assert_eq!(document["ecosystems"][1], json!({"ecosystem": "pypi", "count": 0, "malicious": 0, "vulnerabilities": 0, "error": null}));
    assert_eq!([&document["verdict"], &document["run"], &document["error"]], [&json!("updated"), &Json::Null, &Json::Null]);
    assert_eq!(document["generated_at"], "2026-12-09T15:00:00+00:00");
    assert!(document["snapshot"].as_str().is_some_and(|snapshot| snapshot.len() == 16));
}

#[test]
fn a_refused_download_of_a_later_ecosystem_updates_none() {
    let (document, status, folder) = outcome("update-json-partly", &["npm", "pypi"], &[("PyPI", 404)]);
    assert_eq!(status, 1);
    assert_eq!(document["ecosystems"].as_array().map(Vec::len), Some(1));
    let error = json!({"kind": "HTTPError", "message": "HTTP Error 404: Not Found"});
    assert_eq!(document["ecosystems"][0], json!({"ecosystem": "pypi", "count": null, "malicious": null, "vulnerabilities": null, "error": error}));
    assert_eq!([&document["verdict"], &document["error"], &document["snapshot"]], [&json!("failed"), &error, &Json::Null]);
    assert_eq!(document["run"], json!(format!("saw db update -e npm -e pypi --cache-dir {}", quote(folder.as_str()).with_surrogates_replaced())));
}

#[test]
fn records_that_cannot_be_put_in_place_after_others_were_are_partly_updated() {
    let isolated = Isolated::new("update-json-half").unwrap();
    let folder = isolated.folder("cache").unwrap();
    fs::create_dir_all(folder.join("records/pypi.jsonl/taken")).unwrap();
    let (document, _, status) = run(&folder, &["npm", "pypi"], &[], true);
    assert_eq!((status, &document["verdict"], &document["snapshot"]), (1, &json!("partly-updated"), &Json::Null));
    assert_eq!(document["ecosystems"], json!([{"ecosystem": "npm", "count": 0, "malicious": 0, "vulnerabilities": 0, "error": null}]));
}

#[test]
fn an_unsupported_ecosystem_fails_with_nothing_to_retry() {
    let (document, status, _) = outcome("update-json-unsupported", &["hackage"], &[]);
    assert_eq!(status, 2);
    assert_eq!(document["error"]["kind"], "ValueError");
    assert_eq!([&document["verdict"], &document["run"]], [&json!("failed"), &Json::Null]);
}

#[test]
fn every_ecosystem_refused_fails_and_names_the_retry() {
    let (document, status, folder) = outcome("update-json-failed", &["npm"], &[("npm", 503)]);
    assert_eq!(status, 1);
    assert_eq!(document["ecosystems"].as_array().map(Vec::len), Some(1));
    assert_eq!([&document["verdict"], &document["run"]], [&json!("failed"), &json!(format!("saw db update -e npm --cache-dir {}", quote(folder.as_str()).with_surrogates_replaced()))]);
}
