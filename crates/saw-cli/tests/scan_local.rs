//! Tests for `saw scan` on local targets: the options this build refuses, a clean folder, a path
//! that gives nothing to scan, and a run that requires the advisory database.

use std::fs;

use serde_json::Value as Json;

use saw_cli::arguments::{self, Outcome};
use saw_cli::commands;
use saw_cli::commands::scan::{self, ScanRun};
use saw_platform::env::Environment;
use saw_platform::sandbox::Isolated;
use saw_utils::local_time::Now;

/// 2026-12-15T12:00:00Z.
const NOW: Now = Now { utc_microseconds: 1_797_336_000_000_000, local_offset_seconds: 0 };

fn run(isolated: &Isolated, argv: &[&str]) -> (String, String, u8) {
    run_in(isolated.sandbox().env(), argv)
}

fn run_in(environment: &Environment, argv: &[&str]) -> (String, String, u8) {
    let argv: Vec<String> = std::iter::once("scan").chain(argv.iter().copied()).map(String::from).collect();
    let Ok(Outcome::Run(parsed)) = arguments::parse(&commands::root(), &argv) else { panic!("refused: {argv:?}") };
    let needs = ScanRun { environment, now: NOW, clock: || Ok(NOW) };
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
fn an_option_this_build_does_not_run_refuses_naming_itself() {
    let isolated = Isolated::new("scan-unported").unwrap();
    let folder = project(&isolated);
    for (option, given) in [("--remote", vec!["--remote"]), ("--org", vec!["--org", "your-org"]), ("--sarif", vec!["--sarif", "out.sarif"])] {
        let argv: Vec<&str> = [folder.as_str(), "--json"].into_iter().chain(given.iter().copied()).collect();
        let (out, err, status) = run(&isolated, &argv);
        assert_eq!((out.as_str(), status), ("", 3));
        assert_eq!(err, format!("saw scan: {option} is not yet available in this build\n"));
    }
}

#[test]
fn a_scan_without_json_says_the_terminal_report_is_not_here_yet() {
    let isolated = Isolated::new("scan-terminal").unwrap();
    let folder = project(&isolated);
    let (out, err, status) = run(&isolated, &[folder.as_str()]);
    assert_eq!((out.as_str(), status), ("", 3));
    assert!(err.contains("the terminal report is not yet available in this build; pass --json"), "{err}");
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

#[test]
fn a_path_that_gives_nothing_to_scan_is_named_and_nothing_is_scanned() {
    let isolated = Isolated::new("scan-nothing").unwrap();
    let missing = isolated.root().join("missing").display().to_string();
    let pattern = isolated.root().join("nothing-*").display().to_string();
    let (out, err, status) = run(&isolated, &[missing.as_str(), pattern.as_str(), "--json"]);
    assert_eq!((out.as_str(), status), ("", 2));
    assert_eq!(err, format!("error: {missing} does not exist.\nerror: {pattern} matched nothing.\nNothing was scanned.\n"));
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
fn what_the_settings_ask_that_this_build_does_not_run_refuses_naming_it() {
    let isolated = Isolated::new("scan-settings").unwrap();
    let folder = project(&isolated);
    let reports = isolated.root().join("reports");
    let reports_setting = format!("reports_dir: {}", reports.display());
    for (settings, named) in [
        ("external_audit: true", "the external audit the config turns on is"),
        (reports_setting.as_str(), "the report files the config or the environment asks for are"),
    ] {
        let config = isolated.root().join("security.yml");
        fs::write(&config, format!("settings:\n  {settings}\n")).unwrap();
        let (out, err, status) = run(&isolated, &[folder.as_str(), "--json", "-c", config.to_str().unwrap()]);
        assert_eq!((out.as_str(), status), ("", 3));
        assert!(err.ends_with(&format!("saw scan: {named} not yet available in this build\n")), "{err}");
    }
    let mut variables = isolated.sandbox().env().os_variables().clone();
    variables.insert("STAYAWAKE_REPORTS_DIR".into(), reports.into_os_string());
    let (out, err, status) = run_in(&Environment::from_os_variables(variables), &[folder.as_str(), "--json"]);
    assert_eq!((out.as_str(), status), ("", 3), "{err}");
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
