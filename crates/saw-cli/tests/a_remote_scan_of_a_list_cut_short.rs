//! `saw scan` of a GitHub account whose list of repositories ends early is not clean and says what to do.

use std::cell::Cell;
use std::sync::Arc;

use saw_cli::arguments::{self, Outcome};
use saw_cli::commands;
use saw_cli::commands::scan::{self, ScanRun, signed_out};
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::programs::auditors::AuditorPrograms;
use saw_platform::programs::pager::Pager;
use saw_platform::sandbox::Isolated;
use saw_utils::local_time::Now;
use std::path::Path;

const NOW: Now = Now { utc_microseconds: 1_797_336_000_000_000, local_offset_seconds: 0 };

struct NoPrograms;

impl AuditorPrograms for NoPrograms {
    fn installed(&self, _: &str) -> bool {
        false
    }

    fn inside(&self, _: &str, _: &Path) -> bool {
        false
    }

    fn printed(&self, _: &[String], _: &Path) -> Option<Vec<u8>> {
        None
    }
}

impl Pager for NoPrograms {
    fn took(&self, _: &str, _: &str) -> bool {
        false
    }
}

/// Scan an organization whose list GitHub answers with these pages in turn. Gives what was written and whether the run was clean.
fn scanned(isolated: &Isolated, more: &[&str], pages: &[(u16, &str)]) -> (String, String, bool) {
    let argv: Vec<String> = ["scan", "--org", "acme"].iter().chain(more).map(|word| word.to_string()).collect();
    let Ok(Outcome::Run(parsed)) = arguments::parse(&commands::root(), &argv) else { panic!("refused: {argv:?}") };
    let next = Cell::new(0);
    let transport = |_: &Request| -> Result<Response, NetworkError> {
        let (status, body) = pages[next.replace(next.get() + 1)];
        Ok(Response { status, headers: Vec::new(), body: body.as_bytes().to_vec() })
    };
    let needs = ScanRun { environment: isolated.sandbox().env(), now: NOW, clock: || Ok(NOW), output_is_terminal: false, error_is_terminal: false, release: "1.2.3", pager: &NoPrograms, transport: &transport, auditors: Arc::new(NoPrograms), sign_in: &signed_out, verdict_heard: &|_, _| {} };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = scan::run(&parsed, &needs, &mut out, &mut err);
    (String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap(), status == 0)
}

#[test]
fn a_list_refused_or_ended_after_a_page_is_an_unfinished_run() {
    let isolated = Isolated::new("scan-list-cut-short").unwrap();
    let forks = format!("[{}]", vec![r#"{"full_name": "acme/a-fork", "fork": true}"#; 100].join(", "));
    for pages in [&[(401, "Bad credentials")][..], &[(200, "{}")], &[(200, &forks), (502, "gateway")]] {
        let (out, err, clean) = scanned(&isolated, &[], pages);
        assert!(!clean && out.contains("GitHub's list of repositories") && !out.contains("No targets scanned"), "{out}");
        assert!(err.contains("GitHub's list of repositories — ended early, and repositories may be missing from this run. Check the names you gave, your connection and your sign-in, then run this again\n"), "{err}");
        assert!(!err.contains("No GitHub repositories resolved"), "{err}");
        let (json, _, clean) = scanned(&isolated, &["--json"], pages);
        assert!(!clean && json.contains("GitHub's list of repositories"), "{json}");
    }
    let (_, err, clean) = scanned(&isolated, &[], &[(200, &forks), (200, "[]")]);
    assert!(clean && err.contains("No GitHub repositories resolved."), "{err}");
}
