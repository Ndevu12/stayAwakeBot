//! Tests that a fix says which payloads its branch leaves and which folders it did not scan.

#![cfg(unix)]

mod support;

use std::fs;
use std::path::Path;

use saw_platform::sandbox::Isolated;
use support::kept::Home;
use support::loader_sample::{CLEAN_CONFIG, payload};
use support::run_in;

const SAW: &str = env!("CARGO_BIN_EXE_saw");

/// Commit these files, all under `dist/`.
fn commit(home: &Home, repo: &Path, files: &[(&str, &str)]) {
    fs::create_dir_all(repo.join("dist")).unwrap();
    for (name, content) in files {
        fs::write(repo.join("dist").join(name), content).unwrap();
    }
    home.real(repo, &["add", "-A", "-f"]);
    home.real(repo, &["commit", "-q", "-m", "files"]);
}

/// Give what `saw fix` says in a repository.
fn fixed(home: &Home, repo: &Path, options: &[&str]) -> String {
    let done = run_in(Path::new(SAW), &[&["fix"], options, &["."]].concat(), repo, &home.variables());
    String::from_utf8_lossy(&done.stdout).into_owned() + &done.said()
}

/// The clean configuration with the payload far to its right, which a fix can take out.
fn config_with_the_payload_after_it() -> String {
    let sample = payload();
    let (_, after) = sample.split_once("export default config;").unwrap();
    let (loader, _) = after.split_once("  ").unwrap();
    format!("{}{}{loader}\n", CLEAN_CONFIG.trim_end(), " ".repeat(300))
}

#[test]
fn a_payload_the_branch_keeps_is_not_said_to_be_removed() {
    let home = Home::new(Isolated::new("fix-left-one").unwrap());
    let repo = home.repository("project");
    commit(&home, &repo, &[("postcss.config.mjs", CLEAN_CONFIG)]);
    commit(&home, &repo, &[("postcss.config.mjs", &config_with_the_payload_after_it()), ("born.js", &payload())]);
    let said = fixed(&home, &repo, &[]);
    assert!(said.contains("PARTIAL") && said.contains("removes only some of the files with it from 'main' once merged"), "{said}");
}

#[test]
fn a_payload_your_commits_still_hold_is_named_once_your_checkout_loses_it() {
    let home = Home::new(Isolated::new("fix-left-committed").unwrap());
    let repo = home.repository("project");
    commit(&home, &repo, &[("../postcss.config.mjs", CLEAN_CONFIG)]);
    home.real(&repo, &["checkout", "-q", "-b", "work"]);
    commit(&home, &repo, &[("../postcss.config.mjs", &config_with_the_payload_after_it())]);
    let said = fixed(&home, &repo, &["--json"]);
    assert_eq!(fs::read_to_string(repo.join("postcss.config.mjs")).unwrap(), CLEAN_CONFIG, "{said}");
    assert!(said.contains("\"removed\": [\n        \"postcss.config.mjs\"") && !said.contains("still in it") && !said.contains("postcss.config.mjs:2"), "{said}");
    assert!(said.contains("saw fix amend removes it from your commits") && said.contains("\"history_holds_payload\": true"), "{said}");
}

#[test]
fn a_payload_removed_with_its_folder_is_not_said_to_be_in_the_checkout() {
    let home = Home::new(Isolated::new("fix-left-none").unwrap());
    let repo = home.repository("project");
    commit(&home, &repo, &[("born.js", &payload())]);
    let said = fixed(&home, &repo, &[]);
    assert!(!repo.join("dist").exists() && said.contains("removed dist"), "{said}");
    assert!(!said.contains("still in it") && said.contains("your history still carries it") && said.contains("dist/born.js"), "{said}");
}

#[test]
fn a_staged_payload_removed_with_its_folder_leaves_the_staged_changes_too() {
    let home = Home::new(Isolated::new("fix-left-staged").unwrap());
    let repo = home.repository("project");
    commit(&home, &repo, &[("index.js", CLEAN_CONFIG)]);
    fs::write(repo.join("dist/born.js"), payload()).unwrap();
    home.real(&repo, &["add", "-f", "dist/born.js"]);
    let said = fixed(&home, &repo, &[]);
    let staged = run_in(&home.git, &["ls-files", "dist/born.js"], &repo, &home.variables()).stdout;
    assert!(!repo.join("dist/born.js").exists() && staged.is_empty() && !said.contains("still in it"), "{staged:?}: {said}");
}

#[test]
fn a_folder_the_configuration_leaves_out_is_named_and_its_branch_not_called_clean() {
    let home = Home::new(Isolated::new("fix-left-out").unwrap());
    let repo = home.repository("project");
    commit(&home, &repo, &[("born.js", &payload())]);
    let config = home.dir.join("rules.yml");
    fs::write(&config, "settings:\n  exclude_dirs: [dist]\n").unwrap();
    let said = fixed(&home, &repo, &["--config", config.to_str().unwrap()]);
    assert!(said.contains("'main' is not called clean, because your `exclude_dirs` setting leaves out dist"), "{said}");
    assert!(!said.contains("'main' is clean") && !said.contains("already clean") && !said.contains("no longer carries"), "{said}");
}
