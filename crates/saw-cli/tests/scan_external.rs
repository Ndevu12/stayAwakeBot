//! `saw scan -x/--external`, or the config's `external_audit`, runs each installed auditor in the
//! scanned folder and folds what it reports into the report. The auditor here is a stand-in.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use saw_cli::arguments::{self, Outcome};
use saw_cli::commands;
use saw_cli::commands::scan::{self, ScanRun, signed_out};
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::programs::auditors::AuditorPrograms;
use saw_platform::programs::pager::Pager;
use saw_platform::sandbox::Isolated;
use saw_utils::local_time::Now;

/// 2026-12-15T12:00:00Z.
const NOW: Now = Now { utc_microseconds: 1_797_336_000_000_000, local_offset_seconds: 0 };

/// An osv-scanner installed, reporting one vulnerability in every folder and keeping each command
/// and folder it ran with.
#[derive(Default)]
struct OneVulnerability(Mutex<Vec<(Vec<String>, PathBuf)>>);

impl AuditorPrograms for OneVulnerability {
    fn installed(&self, name: &str) -> bool {
        name == "osv-scanner"
    }

    fn inside(&self, _name: &str, _folder: &Path) -> bool {
        false
    }

    fn printed(&self, argv: &[String], folder: &Path) -> Option<Vec<u8>> {
        self.0.lock().unwrap().push((argv.to_vec(), folder.to_path_buf()));
        let report = r#"{"results": [{"source": {"path": "/x/package-lock.json"}, "packages": [{"package": {"name": "left-pad", "version": "1.3.0", "ecosystem": "npm"}, "vulnerabilities": [{"id": "GHSA-aaaa-bbbb-cccc"}]}]}]}"#;
        Some(report.as_bytes().to_vec())
    }
}

fn run_auditing(isolated: &Isolated, argv: &[&str], auditors: Arc<dyn AuditorPrograms>) -> (String, String, u8) {
    let argv: Vec<String> = std::iter::once("scan").chain(argv.iter().copied()).map(String::from).collect();
    let Ok(Outcome::Run(parsed)) = arguments::parse(&commands::root(), &argv) else { panic!("refused: {argv:?}") };
    let needs = ScanRun { environment: isolated.sandbox().env(), now: NOW, clock: || Ok(NOW), output_is_terminal: false, error_is_terminal: false, release: "1.2.3", pager: &NotPaged, transport: &no_request, auditors, sign_in: &signed_out, verdict_heard: &|_, _| {} };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = scan::run(&parsed, &needs, &mut out, &mut err);
    (String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap(), status)
}

fn project(isolated: &Isolated) -> String {
    let folder = isolated.root().join("home").join("project");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("index.js"), "console.log('hello');\n").unwrap();
    folder.display().to_string()
}

#[test]
fn the_external_audit_the_settings_or_the_option_turn_on_runs_the_installed_auditor_in_the_folder() {
    let isolated = Isolated::new("scan-settings").unwrap();
    let folder = project(&isolated);
    let config = isolated.root().join("security.yml");
    fs::write(&config, "settings:\n  external_audit: true\n").unwrap();
    for argv in [vec![folder.as_str(), "--json", "-c", config.to_str().unwrap()], vec![folder.as_str(), "--json", "-x"]] {
        let auditors = Arc::new(OneVulnerability::default());
        let (out, err, status) = run_auditing(&isolated, &argv, auditors.clone());
        assert_eq!(status, 0);
        assert!(err.contains("#   left-pad@1.3.0\n"), "{err}");
        assert!(out.contains("GHSA-aaaa-bbbb-cccc (via osv-scanner)"), "{out}");
        let command: Vec<String> = ["osv-scanner", "--format", "json", "--recursive", "."].map(String::from).to_vec();
        assert_eq!(*auditors.0.lock().unwrap(), vec![(command, PathBuf::from(&folder))]);
    }
}

#[test]
fn without_the_external_audit_no_auditor_runs() {
    let isolated = Isolated::new("scan-no-external").unwrap();
    let folder = project(&isolated);
    let auditors = Arc::new(OneVulnerability::default());
    let (_, _, status) = run_auditing(&isolated, &[folder.as_str(), "--json"], auditors.clone());
    assert_eq!(status, 0);
    assert!(auditors.0.lock().unwrap().is_empty());
}

fn no_request(_: &Request) -> Result<Response, NetworkError> {
    panic!("the run made a request")
}

struct NotPaged;

impl Pager for NotPaged {
    fn took(&self, _command: &str, _text: &str) -> bool {
        panic!("a run without --pager reached the pager")
    }
}
