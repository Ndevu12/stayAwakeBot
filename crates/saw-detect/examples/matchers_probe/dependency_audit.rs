//! Answers a dependency-audit request: audits the folder a request describes against the database
//! folder it names, with the scan options and the external auditors' vulnerabilities it gives, and
//! reports the findings, the coverage notes and the warnings loading the database printed.

use std::cell::RefCell;
use std::collections::HashSet;
use std::path::PathBuf;
use std::rc::Rc;

use serde_json::{Value as Json, json};

use saw_detect::dependencies::advisories::iso_time::Now;
use saw_detect::dependencies::advisories::store::AdvisoryStore;
use saw_detect::dependencies::advisories::{cache_status, load_corpus};
use saw_detect::matchers::Matcher;
use saw_detect::matchers::dependency_audit::{DependencyAuditMatcher, ExternalAuditors, ExternalFinding};
use saw_detect::signatures::Signatures;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::writing::{Style, to_string};

use crate::snapshot::snapshot;

/// The external auditors' vulnerabilities a request gives, reported unless already reported.
struct StandInAuditors(Vec<ExternalFinding>);

impl ExternalAuditors for StandInAuditors {
    fn findings(&self, already_reported: &HashSet<(SurrogateText, SurrogateText)>) -> Vec<ExternalFinding> {
        let mut reported = already_reported.clone();
        self.0.iter().filter(|found| reported.insert(found.key())).cloned().collect()
    }
}

fn external_findings(request: &Json) -> Vec<ExternalFinding> {
    let field = |found: &Json, key: &str| found[key].as_str().unwrap_or_default().to_string();
    request["external"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|found| ExternalFinding {
            ecosystem: field(found, "ecosystem"),
            package: field(found, "package"),
            version: field(found, "version"),
            advisory_id: field(found, "advisory_id"),
            severity: field(found, "severity"),
            source_tool: field(found, "source_tool"),
            source_path: field(found, "source_path"),
        })
        .collect()
}

/// Audit the folder a request describes. Takes the request and the signatures. Returns the
/// findings, each as its JSON text in main's `json.dumps` layout beside the text its signature
/// matched, the coverage notes and the warnings, or the error that stopped the scan.
pub fn answer(request: &Json, signatures: &Signatures) -> Json {
    let database = PathBuf::from(request["database"].as_str().unwrap_or_default());
    let now = Now {
        utc_microseconds: i128::from(request["now"][0].as_i64().unwrap_or_default()),
        local_offset_seconds: request["now"][1].as_i64().unwrap_or_default(),
    };
    let warnings = Rc::new(RefCell::new(Vec::<String>::new()));
    let printed = Rc::clone(&warnings);
    let store_factory = Box::new(move |served: &[saw_detect::signatures::Signature]| {
        let (loaded_from, printed, status_of) = (database.clone(), Rc::clone(&printed), database.clone());
        let loader = Box::new(move || {
            let reading = load_corpus(&loaded_from);
            printed.borrow_mut().extend(reading.warnings);
            reading.corpus.map(|corpus| corpus.map(Rc::new))
        });
        AdvisoryStore::new(served, loader, Box::new(move || cache_status(&status_of, &now)))
    });
    let matcher = DependencyAuditMatcher::new(store_factory).with_external_auditors(Box::new(StandInAuditors(external_findings(request))));
    let folder = snapshot(request);
    let served = signatures.for_matcher("dependency-audit").to_vec();
    let found = match matcher.scan(&folder, &served) {
        Ok(found) => found
            .iter()
            .map(|found| {
                let written = to_string(&found.finding, Style::LINE).unwrap_or_else(|error| format!("not written: {error}"));
                json!({"json": written, "matched_text": found.matched_text})
            })
            .collect::<Vec<_>>(),
        Err(error) => return json!({"error": error.to_string(), "warnings": warnings.take()}),
    };
    json!({"findings": found, "coverage_notes": folder.coverage_notes.take(), "warnings": warnings.take()})
}
