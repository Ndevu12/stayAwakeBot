//! Tests for `saw scan` on local targets: a clean folder, a path that gives nothing to scan, and a
//! run that requires the advisory database.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use serde_json::Value as Json;

use saw_cli::arguments::{self, Outcome};
use saw_cli::commands;
use saw_cli::commands::scan::{self, ScanRun, signed_out};
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::programs::auditors::AuditorPrograms;
use saw_platform::programs::pager::Pager;
use saw_platform::env::Environment;
use saw_platform::sandbox::Isolated;
use saw_utils::local_time::Now;

/// 2026-12-15T12:00:00Z.
const NOW: Now = Now { utc_microseconds: 1_797_336_000_000_000, local_offset_seconds: 0 };

/// Auditors none of which is installed.
struct NoneInstalled;

impl AuditorPrograms for NoneInstalled {
    fn installed(&self, _name: &str) -> bool {
        false
    }

    fn inside(&self, _name: &str, _folder: &Path) -> bool {
        false
    }

    fn printed(&self, _argv: &[String], _folder: &Path) -> Option<Vec<u8>> {
        None
    }
}

fn run(isolated: &Isolated, argv: &[&str]) -> (String, String, u8) {
    run_in(isolated.sandbox().env(), argv)
}

fn run_in(environment: &Environment, argv: &[&str]) -> (String, String, u8) {
    let argv: Vec<String> = std::iter::once("scan").chain(argv.iter().copied()).map(String::from).collect();
    let Ok(Outcome::Run(parsed)) = arguments::parse(&commands::root(), &argv) else { panic!("refused: {argv:?}") };
    let needs = ScanRun { environment, now: NOW, clock: || Ok(NOW), output_is_terminal: false, error_is_terminal: false, release: "1.2.3", pager: &NotPaged, transport: &no_request, auditors: Arc::new(NoneInstalled), sign_in: &signed_out };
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
fn an_alert_beside_a_json_report_leaves_the_document_alone_and_says_it_skipped_the_issues_on_stderr() {
    let isolated = Isolated::new("scan-alert").unwrap();
    let folder = project(&isolated);
    let (out, err, status) = run(&isolated, &[folder.as_str(), "--json", "--alert"]);
    assert_eq!(status, 0, "{err}");
    assert!(serde_json::from_str::<Json>(&out).is_ok(), "{out}");
    assert!(err.ends_with("Security alerts: 0 infected, 0 suspicious (no token/repo \u{2014} skipped GitHub issues).\n"), "{err}");
}

#[test]
fn a_scan_without_json_prints_the_terminal_report() {
    let isolated = Isolated::new("scan-terminal").unwrap();
    let folder = project(&isolated);
    let (out, err, status) = run(&isolated, &[folder.as_str()]);
    assert_eq!(status, 0, "{err}");
    assert!(out.starts_with("Security scan \u{2014} 2026-12-15T12:00:00+00:00\n"), "{out}");
    assert!(out.contains("~/project"), "{out}");
    assert!(!out.contains('\x1b'), "{out}");
}

#[test]
fn a_clean_folder_is_reported_clean_under_the_name_it_has_in_the_home_folder() {
    let isolated = Isolated::new("scan-clean").unwrap();
    let folder = project(&isolated);
    let (out, err, status) = run(&isolated, &[folder.as_str(), "--json"]);
    assert_eq!(status, 0, "{err}");
    let document: Json = serde_json::from_str(&out).unwrap();
    assert_eq!(document["generated_at"], "2026-12-15T12:00:00+00:00");
    assert_eq!(document["summary"]["targets"], 1);
    assert_eq!(document["results"][0]["target"], "~/project");
    assert_eq!(document["results"][0]["verdict"], "clean");
    assert!(out.ends_with("}\n"));
}

#[cfg(target_os = "linux")]
#[test]
fn folders_whose_names_are_not_utf_8_keep_their_own_names_in_the_json() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let isolated = Isolated::new("scan-exact-names").unwrap();
    let home = isolated.root().join("home");
    for name in [b"caf\xe8", b"caf\xe9"] {
        let folder = home.join("projects").join(OsStr::from_bytes(name));
        for part in ["objects", "refs"] {
            fs::create_dir_all(folder.join(".git").join(part)).unwrap();
        }
        fs::write(folder.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(folder.join("index.js"), "console.log('hello');\n").unwrap();
    }
    let every = home.join("projects/*").display().to_string();
    let (out, err, status) = run(&isolated, &[every.as_str(), "--json"]);
    assert_eq!(status, 0, "{err}");
    for name in ["~/projects/caf\\udce8", "~/projects/caf\\udce9"] {
        assert_eq!(out.matches(&format!("\"target\": \"{name}\"")).count(), 1, "{out}");
    }
}

#[test]
fn a_path_that_gives_nothing_to_scan_is_named_and_nothing_is_scanned() {
    let isolated = Isolated::new("scan-nothing").unwrap();
    let missing = isolated.root().join("missing").display().to_string();
    let pattern = isolated.root().join("nothing-*").display().to_string();
    let (out, err, status) = run(&isolated, &[missing.as_str(), pattern.as_str(), "--json"]);
    assert_eq!((out.as_str(), status), ("", 2));
    assert_eq!(err, format!("error: {missing} does not exist.\nerror: {pattern} matched nothing.\nNothing was scanned.\n"));
}

#[cfg(unix)]
#[test]
fn a_path_under_a_file_is_said_to_be_under_a_file_whatever_its_permissions() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let isolated = Isolated::new("scan-under-a-file").unwrap();
    let root = isolated.root();
    fs::write(root.join("KIT"), "module.exports = 3;\n").unwrap();
    fs::write(root.join("RUN"), "module.exports = 3;\n").unwrap();
    fs::set_permissions(root.join("RUN"), fs::Permissions::from_mode(0o755)).unwrap();
    symlink(root.join("KIT"), root.join("TO-KIT")).unwrap();
    for name in ["KIT", "RUN", "TO-KIT"] {
        let wanted = root.join(name).join("a.js").display().to_string();
        let (out, err, status) = run(&isolated, &[wanted.as_str(), "--json"]);
        assert_eq!((out.as_str(), status), ("", 2));
        assert_eq!(err, format!("error: {wanted} does not exist: {} is a file, not a folder.\nNothing was scanned.\n", root.join(name).display()));
    }
    fs::create_dir(root.join("folder")).unwrap();
    symlink(root.join("folder"), root.join("to-folder")).unwrap();
    let missing = root.join("to-folder").join("a.js").display().to_string();
    assert_eq!(run(&isolated, &[missing.as_str(), "--json"]).1, format!("error: {missing} does not exist.\nNothing was scanned.\n"));
    fs::create_dir(root.join("closed")).unwrap();
    fs::set_permissions(root.join("closed"), fs::Permissions::from_mode(0o000)).unwrap();
    let closed = root.join("closed").join("a.js").display().to_string();
    let said = run(&isolated, &[closed.as_str(), "--json"]).1;
    fs::set_permissions(root.join("closed"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(said, format!("error: {closed} is inside {}, which this account cannot open.\nNothing was scanned.\n", root.join("closed").display()));
}

#[test]
fn a_run_that_requires_the_advisory_database_stops_when_there_is_none() {
    let isolated = Isolated::new("scan-require-db").unwrap();
    let folder = project(&isolated);
    let (out, err, status) = run(&isolated, &[folder.as_str(), "--json", "--require-db"]);
    assert_eq!((out.as_str(), status), ("", 2));
    assert!(err.ends_with("saw scan --require-db: advisory DB not found \u{2014} run `saw db update`.\n"), "{err}");
}

#[test]
fn an_alias_of_scan_names_the_scan_command() {
    let argv: Vec<String> = ["s", "."].iter().map(|word| word.to_string()).collect();
    let Ok(Outcome::Run(parsed)) = arguments::parse(&commands::root(), &argv) else { panic!("refused") };
    let (command, _) = commands::command_at(&commands::root(), &parsed.command);
    assert_eq!(command.name, "scan");
}

#[test]
fn a_reports_folder_setting_that_is_not_text_refuses_only_when_it_is_the_one_chosen() {
    let isolated = Isolated::new("scan-reports-setting").unwrap();
    let folder = project(&isolated);
    let config = isolated.root().join("security.yml");
    fs::write(&config, "settings:\n  reports_dir: 5\n").unwrap();
    let (out, err, status) = run(&isolated, &[folder.as_str(), "--json", "-c", config.to_str().unwrap()]);
    assert_eq!((out.as_str(), status), ("", 2));
    let notice = format!("error: the config setting `reports_dir` in '{}' cannot be used. Correct it, or pass another with --config <path>.\n", config.display());
    assert!(err.ends_with(&notice), "{err}");
    let chosen = isolated.root().join("chosen");
    let (_, err, status) = run(&isolated, &[folder.as_str(), "--json", "-c", config.to_str().unwrap(), "-d", chosen.to_str().unwrap()]);
    assert_eq!(status, 0, "{err}");
}

#[test]
fn a_scan_leaves_nothing_in_the_temporary_folder() {
    let isolated = Isolated::new("scan-scratch").unwrap();
    let folder = project(&isolated);
    let (_, err, status) = run(&isolated, &[folder.as_str(), "--json"]);
    assert_eq!(status, 0, "{err}");
    let left: Vec<_> = fs::read_dir(isolated.root().join("tmp")).unwrap().map(|entry| entry.unwrap().file_name()).collect();
    assert!(left.is_empty(), "{left:?} {err}");
}

#[test]
fn the_report_files_go_to_the_named_folder_else_the_environment_s_else_the_config_s() {
    let isolated = Isolated::new("scan-reports-dir").unwrap();
    let folder = project(&isolated);
    let config = isolated.root().join("security.yml");
    fs::write(&config, format!("settings:\n  reports_dir: {}\n", isolated.root().join("set").display())).unwrap();
    let mut variables = isolated.sandbox().env().os_variables().clone();
    variables.insert("STAYAWAKE_REPORTS_DIR".into(), isolated.root().join("from-env").into_os_string());
    let environment = Environment::from_os_variables(variables);
    for (named, written) in [(Some("named"), "named"), (None, "from-env")] {
        let named = named.map(|name| isolated.root().join(name).display().to_string());
        let mut argv = vec![folder.as_str(), "-c", config.to_str().unwrap()];
        argv.extend(named.iter().flat_map(|name| ["-d", name.as_str()]));
        let (_, err, status) = run_in(&environment, &argv);
        assert_eq!(status, 0, "{err}");
        assert!(isolated.root().join(written).join("latest.json").is_file(), "{err}");
    }
    let (_, err, status) = run(&isolated, &[folder.as_str(), "-c", config.to_str().unwrap()]);
    assert_eq!(status, 0, "{err}");
    assert!(isolated.root().join("set").join("latest.md").is_file(), "{err}");
}

/// A pager these runs never reach.
/// Refuse every request: a run here sends none.
fn no_request(_: &Request) -> Result<Response, NetworkError> {
    panic!("the run made a request")
}

struct NotPaged;

impl Pager for NotPaged {
    fn took(&self, _command: &str, _text: &str) -> bool {
        panic!("a run without --pager reached the pager")
    }
}
