//! Tests for where a trusted config's own signature database is read from.

use std::fs;
use std::path::Path;

use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_platform::sandbox::Isolated;

fn signatures_named(id: &str) -> String {
    format!("signatures:\n  - {{id: {id}, category: c, severity: high, matcher: content, description: d, confidence: heuristic}}\n")
}

fn ids_read(config: &Path, installed: bool, working_folder: &Path) -> Option<Vec<String>> {
    let request = PolicyRequest {
        named_config: (!installed).then_some(config),
        installed_with: installed.then_some(config),
        working_folder,
        acts_on: "the current repository",
        switches: Switches::default(),
    };
    let policy = resolve(&request).policy?;
    Some(policy.signatures().every_signature().iter().map(|signature| signature.id().to_string()).collect())
}

#[test]
fn a_relative_signature_path_is_read_beside_the_config_never_in_the_scanned_folder() {
    let sandbox = Isolated::new("signatures-beside-config").unwrap();
    let operator = sandbox.root().join("operator");
    let scanned = sandbox.root().join("scanned");
    fs::create_dir_all(operator.join("sigs")).unwrap();
    fs::create_dir_all(scanned.join("sigs")).unwrap();
    fs::write(operator.join("sigs").join("own.yml"), signatures_named("the-operators")).unwrap();
    fs::write(scanned.join("sigs").join("own.yml"), signatures_named("the-scanned-folders")).unwrap();
    let config = operator.join("security.yml");
    fs::write(&config, "settings:\n  signatures_path: sigs/own.yml\n").unwrap();
    for installed in [true, false] {
        assert_eq!(ids_read(&config, installed, &scanned), Some(vec!["the-operators".to_string()]), "installed: {installed}");
    }
}

#[test]
fn a_relative_signature_path_absent_beside_the_config_refuses_the_run() {
    let sandbox = Isolated::new("signatures-absent-beside-config").unwrap();
    let operator = sandbox.root().join("operator");
    let scanned = sandbox.root().join("scanned");
    fs::create_dir_all(&operator).unwrap();
    fs::create_dir_all(scanned.join("sigs")).unwrap();
    fs::write(scanned.join("sigs").join("own.yml"), signatures_named("the-scanned-folders")).unwrap();
    let config = operator.join("security.yml");
    fs::write(&config, "settings:\n  signatures_path: sigs/own.yml\n").unwrap();
    assert_eq!(ids_read(&config, true, &scanned), None);
}
