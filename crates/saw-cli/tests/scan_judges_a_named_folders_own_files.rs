//! `saw scan <folder>` judges the files in the folder that no repository below it holds, beside
//! those repositories, and a bare run still judges repositories alone.

#![cfg(unix)]

mod support;

use std::fs;
use std::path::Path;

use saw_platform::sandbox::Isolated;
use serde_json::Value as Json;
use support::payload_repository::{git, loader_line, saw};

/// Give each target the report names with its verdict and the paths of its findings, each once.
fn judged(report: &[u8]) -> Vec<(String, String, Vec<String>)> {
    let document: Json = serde_json::from_slice(report).expect("a JSON report");
    let mut targets: Vec<(String, String, Vec<String>)> = document["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|result| {
            let mut paths: Vec<String> = result["findings"].as_array().unwrap().iter().map(|finding| finding["path"].as_str().unwrap().to_string()).collect();
            paths.sort();
            paths.dedup();
            (result["target"].as_str().unwrap().to_string(), result["verdict"].as_str().unwrap().to_string(), paths)
        })
        .collect();
    targets.sort();
    targets
}

/// Make a repository with one empty commit in a folder.
fn empty_repository(sandbox: &Isolated, folder: &Path) {
    fs::create_dir_all(folder).unwrap();
    git(sandbox, folder, &["init", "-q", "-b", "main"]);
    git(sandbox, folder, &["commit", "-q", "--allow-empty", "-m", "first"]);
}

fn verdicts(targets: &[(String, String, Vec<String>)]) -> Vec<&str> {
    targets.iter().map(|(_, verdict, _)| verdict.as_str()).collect()
}

#[test]
fn a_folder_inside_a_repository_is_judged_beside_the_repository_below_it() {
    let sandbox = Isolated::new("own-files-inside").unwrap();
    let app = fs::canonicalize(sandbox.root()).unwrap().join("app");
    fs::create_dir_all(app.join("lib")).unwrap();
    git(&sandbox, &app, &["init", "-q", "-b", "main"]);
    fs::write(app.join("lib/bad.js"), loader_line()).unwrap();
    empty_repository(&sandbox, &app.join("lib/nested"));
    git(&sandbox, &app, &["add", "lib/bad.js"]);
    git(&sandbox, &app, &["commit", "-q", "-m", "app"]);
    let done = saw(&sandbox, &app, &["scan", "lib", "--json", "--no-advisories"], None);
    let targets = judged(&done.stdout);
    assert!(targets.iter().any(|(_, verdict, paths)| verdict == "infected" && paths == &["lib/bad.js".to_string()]), "{targets:?} {}", done.said());
    assert!(targets.iter().any(|(target, verdict, _)| target.ends_with("lib/nested") && verdict == "clean"), "{targets:?}");
}

#[test]
fn a_loose_file_beside_a_repository_is_judged_and_the_repository_once() {
    let sandbox = Isolated::new("own-files-plain").unwrap();
    let plain = fs::canonicalize(sandbox.root()).unwrap().join("plain");
    empty_repository(&sandbox, &plain.join("repo"));
    fs::write(plain.join("repo/inner.js"), loader_line()).unwrap();
    fs::write(plain.join("loose.js"), loader_line()).unwrap();
    let done = saw(&sandbox, &plain, &["scan", ".", "--json", "--no-advisories"], None);
    let targets = judged(&done.stdout);
    let mut found: Vec<&String> = targets.iter().flat_map(|(_, _, paths)| paths).collect();
    found.sort();
    assert_eq!(found, vec!["inner.js", "loose.js"], "{targets:?} {}", done.said());
    assert_eq!(verdicts(&targets), vec!["infected", "infected"], "{targets:?}");
}

#[test]
fn a_folder_of_clean_repositories_and_clean_files_stays_clean() {
    let sandbox = Isolated::new("own-files-clean").unwrap();
    let plain = fs::canonicalize(sandbox.root()).unwrap().join("plain");
    empty_repository(&sandbox, &plain.join("one"));
    empty_repository(&sandbox, &plain.join("two"));
    fs::write(plain.join("notes.md"), "# notes\n").unwrap();
    let done = saw(&sandbox, &plain, &["scan", ".", "--json", "--no-advisories"], None);
    let targets = judged(&done.stdout);
    assert_eq!(verdicts(&targets), vec!["clean", "clean", "clean"], "{targets:?} {}", done.said());
}

#[test]
fn a_bare_run_judges_the_repositories_under_the_home_folder_alone() {
    let sandbox = Isolated::new("own-files-bare").unwrap();
    let home = fs::canonicalize(sandbox.root()).unwrap().join("home");
    empty_repository(&sandbox, &home.join("dev/one"));
    fs::write(home.join("dev/notes.md"), "# notes\n").unwrap();
    let done = saw(&sandbox, &home, &["scan", "--json", "--no-advisories"], None);
    let targets: Vec<String> = judged(&done.stdout).into_iter().map(|(target, _, _)| target).collect();
    assert_eq!(targets, vec!["~/dev/one".to_string()], "{}", done.said());
}
