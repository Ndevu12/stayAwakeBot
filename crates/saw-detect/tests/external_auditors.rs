//! osv-scanner's report is read and each installed auditor runs in the scanned folder, each vulnerability
//! kept once and those already reported left out. The auditors here are stand-ins: no program runs.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use saw_detect::matchers::MatcherError;
use saw_detect::matchers::dependency_audit::{ExternalAuditors, ExternalFinding, InstalledAuditors, Reported, auditors, osv_scanner_findings};
use saw_platform::programs::auditors::AuditorPrograms;
use saw_utils::encodings::surrogate_text::SurrogateText;

const REPORT: &str = r#"{"results": [
  {"source": {"path": "/work/app/package-lock.json"}, "packages": [
    {"package": {"name": "lodash", "version": "4.17.15", "ecosystem": "npm"},
     "vulnerabilities": [{"id": "CVE-2020-8203", "database_specific": {"severity": "HIGH"}}, {"id": ""}, {"id": "GHSA-jf85-cpcp-j695"}, {"id": "GHSA-jf85-cpcp-j695"}]},
    {"package": {"name": "", "version": "1.0.0"}, "vulnerabilities": 5},
    {"package": {"name": "requests", "version": null, "ecosystem": "PyPI:3"}, "vulnerabilities": [{"id": 7, "database_specific": {"severity": "Critical"}}]}]},
  {"source": null, "packages": null},
  {"packages": [{"package": {"name": "x", "version": "1"}, "vulnerabilities": [{"id": "OSV-1", "database_specific": {"severity": "unknown"}}]}]}
]}"#;

fn found(ecosystem: &str, package: &str, version: &str, advisory_id: &str, severity: &str, source_path: &str) -> ExternalFinding {
    let text = |value: &str| value.to_string();
    ExternalFinding {
        ecosystem: text(ecosystem),
        package: text(package),
        version: text(version),
        advisory_id: text(advisory_id),
        severity: text(severity),
        source_tool: text("osv-scanner"),
        source_path: text(source_path),
    }
}

/// An osv-scanner stand-in: installed or not, printing a set output and keeping each run.
struct StandIn {
    installed: bool,
    inside: bool,
    output: Option<Vec<u8>>,
    runs: Mutex<Vec<(Vec<String>, PathBuf)>>,
}

impl AuditorPrograms for StandIn {
    fn installed(&self, name: &str) -> bool {
        self.installed && name == "osv-scanner"
    }

    fn inside(&self, _name: &str, _folder: &Path) -> bool {
        self.inside
    }

    fn printed(&self, argv: &[String], folder: &Path) -> Option<Vec<u8>> {
        self.runs.lock().unwrap().push((argv.to_vec(), folder.to_path_buf()));
        self.output.clone()
    }
}

fn audited(installed: bool, output: Option<&[u8]>, reported: &Reported) -> (Result<Vec<ExternalFinding>, MatcherError>, Vec<(Vec<String>, PathBuf)>) {
    audited_from(StandIn { installed, inside: false, output: output.map(<[u8]>::to_vec), runs: Mutex::default() }, reported)
}

fn audited_from(stand_in: StandIn, reported: &Reported) -> (Result<Vec<ExternalFinding>, MatcherError>, Vec<(Vec<String>, PathBuf)>) {
    let stand_in = Arc::new(stand_in);
    let source = InstalledAuditors::new(stand_in.clone(), auditors());
    let answer = source.findings(Some(Path::new("/work/app")), reported);
    let runs = stand_in.runs.lock().unwrap().clone();
    (answer, runs)
}

#[test]
fn a_report_gives_each_vulnerability_of_a_named_and_versioned_package_with_its_file_and_severity() {
    let expected = vec![
        found("npm", "lodash", "4.17.15", "CVE-2020-8203", "high", "package-lock.json"),
        found("npm", "lodash", "4.17.15", "GHSA-jf85-cpcp-j695", "medium", "package-lock.json"),
        found("npm", "lodash", "4.17.15", "GHSA-jf85-cpcp-j695", "medium", "package-lock.json"),
        found("pypi", "requests", "None", "7", "critical", "package-lock.json"),
        found("", "x", "1", "OSV-1", "medium", ""),
    ];
    assert_eq!(osv_scanner_findings(REPORT).unwrap(), expected);
}

#[test]
fn text_that_is_not_json_gives_nothing_and_json_of_another_shape_raises_as_main_raises() {
    for report in ["not json", "{", ""] {
        assert_eq!(osv_scanner_findings(report).unwrap(), Vec::new(), "{report:?}");
    }
    let raised = |report: &str| osv_scanner_findings(report).unwrap_err().to_string();
    assert_eq!(raised("[]"), "AttributeError: 'list' object has no attribute 'get'");
    assert_eq!(raised(r#"{"results": 5}"#), "TypeError: 'int' object is not iterable");
    assert_eq!(raised(r#"{"results": {"a": 1}}"#), "AttributeError: 'str' object has no attribute 'get'");
    assert_eq!(raised(r#"{"results": [{"source": "x"}]}"#), "AttributeError: 'str' object has no attribute 'get'");
    assert_eq!(raised(r#"{"results": [{"packages": [{"package": {"name": "a", "version": "1"}, "vulnerabilities": [{"id": "X", "database_specific": [1]}]}]}]}"#), "AttributeError: 'list' object has no attribute 'get'");
}

#[test]
fn an_installed_auditor_runs_in_the_folder_and_keeps_each_vulnerability_once_leaving_out_those_already_reported() {
    let reported: Reported = [(SurrogateText::Text("CVE-2020-8203".into()), SurrogateText::Text("lodash@4.17.15".into()))].into_iter().collect();
    let (answer, runs) = audited(true, Some(REPORT.as_bytes()), &reported);
    let advisories: Vec<String> = answer.unwrap().into_iter().map(|found| format!("{}@{} {}", found.package, found.version, found.advisory_id)).collect();
    assert_eq!(advisories, ["lodash@4.17.15 GHSA-jf85-cpcp-j695", "requests@None 7", "x@1 OSV-1"]);
    let command: Vec<String> = ["osv-scanner", "--format", "json", "--recursive", "."].map(String::from).to_vec();
    assert_eq!(runs, vec![(command, PathBuf::from("/work/app"))]);
}

#[test]
fn an_auditor_not_installed_never_runs_and_one_that_prints_nothing_or_fails_gives_nothing() {
    let reported = Reported::new();
    let (answer, runs) = audited(false, Some(REPORT.as_bytes()), &reported);
    assert_eq!((answer.unwrap(), runs.len()), (Vec::new(), 0));
    for output in [None, Some(&b""[..])] {
        let (answer, runs) = audited(true, output, &reported);
        assert_eq!((answer.unwrap(), runs.len()), (Vec::new(), 1));
    }
}

#[test]
fn output_that_is_not_utf8_or_a_report_of_another_shape_stops_the_scan_as_main_raises() {
    let reported = Reported::new();
    let unscannable = |output: &[u8]| match audited(true, Some(output), &reported).0 {
        Err(MatcherError::Unscannable(why)) => why,
        other => panic!("{other:?}"),
    };
    assert_eq!(unscannable(b"{\"results\": [\xff]}"), "UnicodeDecodeError: 'utf-8' codec can't decode byte 0xff in position 13: invalid start byte");
    assert_eq!(unscannable(b"null"), "AttributeError: 'NoneType' object has no attribute 'get'");
    let source = InstalledAuditors::new(Arc::new(StandIn { installed: true, inside: false, output: None, runs: Mutex::default() }), auditors());
    assert!(matches!(source.findings(None, &reported), Err(MatcherError::Unscannable(_))));
}

#[test]
fn an_auditor_inside_the_scanned_folder_is_never_run_and_the_audit_says_so() {
    let stand_in = StandIn { installed: true, inside: true, output: Some(REPORT.as_bytes().to_vec()), runs: Mutex::default() };
    let (answer, runs) = audited_from(stand_in, &Reported::new());
    assert!(runs.is_empty(), "{runs:?}");
    match answer {
        Err(MatcherError::Unscannable(why)) => assert_eq!(why, "osv-scanner was not run: it is inside the scanned folder"),
        other => panic!("{other:?}"),
    }
}
