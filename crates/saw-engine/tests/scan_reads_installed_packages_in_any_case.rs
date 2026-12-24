//! A scan judges the packages installed in a folder whose name is `node_modules` in other letter case.

#[allow(dead_code)]
mod support {
    pub mod judged_scans;
    pub mod real_repositories;
}

use std::fs;
use std::path::Path;

use saw_engine::judge::Judgement;
use saw_model::judgement::Outcome;
use saw_platform::sandbox::Isolated;
use support::judged_scans::{repository, scanned};

/// Install a known malicious version of a package at a folder.
fn installed_at(repo: &Path, folder: &str) {
    let package = repo.join(folder).join("html-to-gutenberg");
    fs::create_dir_all(&package).unwrap();
    fs::write(package.join("package.json"), r#"{"name": "html-to-gutenberg", "version": "4.2.11"}"#).unwrap();
}

fn malicious_paths(judged: &Judgement) -> Vec<String> {
    let mut paths: Vec<String> = judged.findings().iter().filter(|finding| finding.signature_id == "malicious-dependency").map(|finding| finding.path.with_surrogates_replaced()).collect();
    paths.sort();
    paths.dedup();
    paths
}

#[test]
fn a_malicious_package_is_found_in_an_installed_folder_in_other_capitals() {
    for (at, folder) in ["Node_Modules", "NODE_MODULES", "node_modules/a/Node_Modules", "app/Node_Modules"].into_iter().enumerate() {
        let isolated = Isolated::new(&format!("installed-capitals-{at}")).unwrap();
        let repo = repository(&isolated);
        installed_at(&repo, folder);
        let judged = scanned(&isolated, &repo);
        let expected = format!("{folder}/html-to-gutenberg/package.json");
        assert_eq!((judged.outcome(), malicious_paths(&judged)), (Outcome::Infected, vec![expected]), "{folder}");
    }
}

/// Write a project at a folder that locks one package and installs it with another beside it at an install folder.
fn project_at(repo: &Path, project: &str, installed: &str) {
    let folder = repo.join(project);
    let lock = r#"{"name": "app", "lockfileVersion": 3, "packages": {"": {"name": "app", "dependencies": {"left-pad": "1.3.0"}}, "node_modules/left-pad": {"version": "1.3.0"}}}"#;
    for (path, text) in [
        ("package.json", r#"{"name": "app", "dependencies": {"left-pad": "1.3.0"}}"#.to_string()),
        ("package-lock.json", lock.to_string()),
        (&format!("{installed}/left-pad/package.json"), r#"{"name": "left-pad", "version": "1.3.0"}"#.to_string()),
        (&format!("{installed}/not-locked/package.json"), r#"{"name": "not-locked", "version": "1.0.0"}"#.to_string()),
    ] {
        fs::create_dir_all(folder.join(path).parent().unwrap()).unwrap();
        fs::write(folder.join(path), text).unwrap();
    }
}

#[test]
fn a_project_s_own_lockfile_accounts_for_what_its_install_folder_in_other_capitals_holds() {
    let isolated = Isolated::new("installed-capitals-locked").unwrap();
    let repo = repository(&isolated);
    project_at(&repo, "app", "Node_Modules");
    let judged = scanned(&isolated, &repo);
    let mut found: Vec<(String, String)> = judged.findings().iter().map(|finding| (finding.signature_id.clone(), finding.path.with_surrogates_replaced())).collect();
    found.sort();
    found.dedup();
    assert_eq!(found, vec![("ghost-package".to_string(), "app/Node_Modules/not-locked/package.json".to_string())]);
}

#[test]
fn the_install_folder_is_told_by_its_whole_name() {
    let isolated = Isolated::new("installed-other-name").unwrap();
    let repo = repository(&isolated);
    installed_at(&repo, "node_modules_old");
    let judged = scanned(&isolated, &repo);
    assert_eq!(malicious_paths(&judged), Vec::<String>::new());
}
