//! Tests for wording `saw db update` and `saw db status` as main does.

use saw_model::advisory_cache::CacheProblem;
use saw_model::advisory_update::{UpdateStopped, UpdatedEcosystem};
use saw_present::advisory_database::{problem_line, update_report, update_stopped};

#[test]
fn an_update_lists_each_ecosystem_and_the_total() {
    let updated = [UpdatedEcosystem { ecosystem: "npm".into(), count: 12, malicious: 2, vulnerabilities: 10 }, UpdatedEcosystem { ecosystem: "pypi".into(), count: 1, malicious: 0, vulnerabilities: 1 }];
    let report = update_report(&updated, "/cache");
    let lines: Vec<&str> = report.lines().collect();
    assert_eq!(lines[1], "  npm             2 malicious \u{b7}     10 vulnerabilities");
    assert_eq!(lines[3], "  total           2 malicious \u{b7}     11 vulnerabilities");
    assert_eq!(lines[5], "cache: /cache");
}

#[test]
fn a_stopped_update_names_a_refusal_apart_from_a_failure() {
    assert_eq!(update_stopped(&UpdateStopped::Refused { exception: "ValueError".into(), text: "bad".into() }), "saw db update: bad");
    assert_eq!(update_stopped(&UpdateStopped::Failed { exception: "URLError".into(), text: "down".into() }), "saw db update failed: URLError: down");
}

#[test]
fn a_stale_database_names_its_age_and_the_most_allowed() {
    assert_eq!(problem_line(&CacheProblem::TooOld { age_days: 40, most_days: "30".into() }), "\u{2717} DB is 40 day(s) old (> 30).");
}
