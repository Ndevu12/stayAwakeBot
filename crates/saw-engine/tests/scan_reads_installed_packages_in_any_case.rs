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

#[test]
fn the_install_folder_is_told_by_its_whole_name() {
    let isolated = Isolated::new("installed-other-name").unwrap();
    let repo = repository(&isolated);
    installed_at(&repo, "node_modules_old");
    let judged = scanned(&isolated, &repo);
    assert_eq!(malicious_paths(&judged), Vec::<String>::new());
}
