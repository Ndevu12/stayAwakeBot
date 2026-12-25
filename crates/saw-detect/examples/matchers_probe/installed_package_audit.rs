//! Runs the installed-package audit over the folder a request names, against the advisory database
//! it names, and answers with the findings and the notes the audit left.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::rc::Rc;

use serde_json::{Value as Json, json};

use saw_detect::dependencies::advisories::store::AdvisoryStore;
use saw_detect::dependencies::advisories::{CacheStatus, load_corpus};
use saw_detect::dependencies::installed::ScanPlace;
use saw_detect::matchers::Matcher;
use saw_detect::matchers::content::Corroborators;
use saw_detect::matchers::dependency_audit::StoreFactory;
use saw_detect::matchers::installed_package_audit::InstalledPackageAuditMatcher;
use saw_detect::signatures::Signature;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::loads;
use saw_utils::json::writing::{Style, to_string};

use crate::snapshot::{snapshot, texts};

/// Read a list of signatures written as JSON text. Takes the text. Returns them, none when the
/// value is not a list.
fn signatures(text: &Json) -> Vec<Signature> {
    match text.as_str().map(loads) {
        Some(Ok(Value::List(items))) => items.iter().map(Signature::new).collect(),
        _ => Vec::new(),
    }
}

/// Build the stores a scan uses over the database a folder holds. Takes the folder. Returns the
/// builder.
fn stores_over(database: PathBuf) -> StoreFactory {
    Box::new(move |signatures: &[Signature]| {
        let folder = database.clone();
        let reported = database.clone();
        AdvisoryStore::new(
            signatures,
            Box::new(move || load_corpus(&folder).corpus.map(|corpus| corpus.map(Rc::new))),
            Box::new(move || Ok(CacheStatus::Absent { cache_dir: reported.clone() })),
        )
    })
}

/// Answer a request to run the installed-package audit. Takes the request: the root, the folder
/// the scan walks, the folder names left out, whether the scan is deep, the database folder, the
/// home folder, the signatures served and every signature, and what the target reads. Returns the
/// findings, each as its JSON text in main's `json.dumps` layout beside the text its signature
/// matched, and the notes, or the error that stopped the scan.
pub fn audit_answer(request: &Json) -> Json {
    let exec_sink = request["exec_sink"].as_bool() == Some(true);
    let corroborators = Corroborators::new(Box::new(move |_| Ok(exec_sink)));
    let home = SurrogateText::Text(request["home"].as_str().unwrap_or_default().to_string());
    let database = PathBuf::from(request["database"].as_str().unwrap_or_default());
    let mut matcher = InstalledPackageAuditMatcher::new(corroborators, signatures(&request["every"]), stores_over(database), home);
    if let Some(budget) = request["deep_sweep_budget"].as_i64() {
        matcher = matcher.with_deep_sweep_budget(budget);
    }
    let mut folder = snapshot(request);
    let exclude: BTreeSet<String> = texts(&request["exclude_dirs"]).into_iter().collect();
    let root = PathBuf::from(request["root"].as_str().unwrap_or_default());
    let scan_root = PathBuf::from(request["scan_root"].as_str().unwrap_or_default());
    folder.installed = (request["reads_checkout"].as_bool() != Some(false)).then(|| ScanPlace::new(root, scan_root, exclude));
    match matcher.scan(&folder, &signatures(&request["served"])) {
        Ok(found) => {
            let findings: Vec<Json> = found.iter().map(|found| {
                let written = to_string(&found.finding, Style::LINE).unwrap_or_else(|error| format!("not written: {error}"));
                json!({"json": written, "matched_text": found.matched_text})
            }).collect();
            json!({"findings": findings, "notes": folder.coverage_notes.take()})
        }
        Err(error) => json!({"error": error.to_string()}),
    }
}
