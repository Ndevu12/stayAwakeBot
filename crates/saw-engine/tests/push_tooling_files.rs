//! Tests that the files a worm's push tooling leaves in a repository are found by their name and
//! content, and that a file of another name or content is left alone.

#![cfg(unix)]

#[allow(dead_code)]
mod support {
    pub mod judged_scans;
    pub mod real_repositories;
}

use std::fs;

use saw_model::finding::Confidence;
use saw_platform::sandbox::Isolated;
use support::judged_scans::scanned;

const SIGNATURES: [&str; 2] = ["push-tooling-branch-map", "push-tooling-script"];

/// Give a branch map in the tooling's layout, over lines or compact.
fn branch_map(compact: bool) -> String {
    let map = r#"{ "default_branch": "main", "branches": [ "main", "dev" ], "parent": { "main": null, "dev": "main" }, "order": [ "main", "dev" ] }"#;
    if compact { map.replace(' ', "") } else { map.replace("{ ", "{\n  ").replace(", \"", ",\n  \"") }
}

/// Give the push tooling findings a scan of a folder holding these files makes, by path and id.
fn found(case: &str, files: &[(&str, String)]) -> Vec<(String, String)> {
    let isolated = Isolated::new(case).unwrap();
    let folder = isolated.folder("repo").unwrap();
    for (path, text) in files {
        let file = folder.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, text).unwrap();
    }
    let judged = scanned(&isolated, &folder);
    let mut named: Vec<(String, String)> = judged.findings().iter().filter(|finding| SIGNATURES.contains(&finding.signature_id.as_str())).inspect(|finding| assert_eq!(finding.confidence, Confidence::Confirmed, "{case}")).map(|finding| (finding.path.with_surrogates_replaced(), finding.signature_id.clone())).collect();
    named.sort();
    named
}

#[test]
fn the_branch_map_and_the_push_scripts_are_found_wherever_they_sit() {
    let pushes = "@echo off\r\ngit add -A\r\ngit commit -m update\r\ngit push origin HEAD\r\n".to_string();
    let files = [("branch_structure.json", branch_map(false)), ("app/branch_structure.json", branch_map(true)), ("temp_auto_push.bat", pushes.clone()), ("tools/temp_interactive_push.bat", pushes.to_uppercase())];
    let expected: Vec<(String, String)> = [("app/branch_structure.json", 0), ("branch_structure.json", 0), ("temp_auto_push.bat", 1), ("tools/temp_interactive_push.bat", 1)].iter().map(|(path, id)| (path.to_string(), SIGNATURES[*id].to_string())).collect();
    assert_eq!(found("push-tooling-found", &files), expected);
}

#[test]
fn a_file_of_another_name_or_content_is_left_alone() {
    let pushes = "git push origin HEAD\r\n".to_string();
    let cases: [(&str, String); 9] = [
        ("branches.json", branch_map(false)),
        ("branch_structure.json", r#"{ "branches": [ "main" ], "default_branch": "main" }"#.to_string()),
        ("branch_structure.json", r#"{ "default_branch": { "name": "main" }, "branches": [] }"#.to_string()),
        ("push.bat", pushes.clone()),
        ("temp_auto_push.bat.txt", pushes),
        ("temp_auto_push.bat", "@echo off\r\necho pushed\r\n".to_string()),
        ("branch_structure.json", r#"{"default_branch":"main","branches":[]}"#.to_string()),
        ("docs/branch_structure.json", "{\n  \"default_branch\": \"main\",\n  \"branches\": [\"main\", \"dev\"]\n}\n".to_string()),
        ("temp_auto_push.bat", "@echo off\r\necho Push disabled\r\nexit /b 0\r\n".to_string()),
    ];
    for (case, (path, text)) in cases.into_iter().enumerate() {
        assert_eq!(found(&format!("push-tooling-alone-{case}"), &[(path, text)]), Vec::<(String, String)>::new(), "case {case}");
    }
}
