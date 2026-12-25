//! Tests for the run history: it keeps its newest lines within its largest size, and adds nothing
//! while it is turned off.

use std::fs;

use saw_domains::run_history::{NO_HISTORY, Run, add_run, history_file};
use saw_platform::env::Environment;
use saw_platform::sandbox::Isolated;

fn run(verdict: &str) -> Run {
    Run { at: "2026-12-26T00:00:00+02:00".into(), saw: "1.2.3".into(), command: "scan".into(), options: vec!["--json".into()], targets: 1, verdict: verdict.into(), took_ms: 5 }
}

#[test]
fn a_full_history_drops_its_oldest_lines_for_the_newest() {
    let isolated = Isolated::new("run-history-full").unwrap();
    let environment = isolated.sandbox().env();
    let file = history_file(environment);
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    let old_line = format!("{{\"old\":\"{}\"}}\n", "x".repeat(1000));
    fs::write(&file, old_line.repeat(300)).unwrap();
    add_run(environment, &run("newest")).unwrap();
    let kept = fs::read_to_string(&file).unwrap();
    assert!(kept.len() <= 256 * 1024, "{}", kept.len());
    assert!(kept.lines().last().unwrap().contains("\"verdict\":\"newest\""));
    assert!(kept.lines().count() > 1);
}

#[test]
fn nothing_is_added_while_the_history_is_turned_off() {
    let isolated = Isolated::new("run-history-off").unwrap();
    let mut variables = isolated.sandbox().env().variables().clone();
    variables.insert(NO_HISTORY.into(), "1".into());
    let environment = Environment::from_variables(variables);
    add_run(&environment, &run("clean")).unwrap();
    assert!(!history_file(&environment).exists());
}
