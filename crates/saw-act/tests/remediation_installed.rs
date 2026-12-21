//! A confirmed infection's installed trees, builds and lockfiles go, and what the operator keeps stays.

use std::fs;

use saw_act::remediation::installed::{
    derived_paths, kept_paths, lockfile_stays, remove_confirmed, unmatched_keep,
};
use saw_platform::env::Environment;
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;

fn keep(given: &[&str]) -> Vec<SurrogateText> {
    given.iter().map(|entry| SurrogateText::from(*entry)).collect()
}

#[test]
fn installed_trees_builds_and_lockfiles_go() {
    let sandbox = Isolated::new("installed-remove").unwrap();
    let root = sandbox.folder("repo").unwrap();
    for file in [
        "node_modules/evil/index.js",
        "pkg/node_modules/x/i.js",
        ".pnp.cjs",
        "dist/app.js",
        "package-lock.json",
        "src/app.js",
    ] {
        sandbox.file(&format!("repo/{file}"), b"{}").unwrap();
    }
    let mut unreadable = Vec::new();
    assert_eq!(derived_paths(&root, &mut unreadable, &[]).len(), 3);
    let report = remove_confirmed(&root, &[], true, None).unwrap();
    assert_eq!(
        (
            report.removed_trees,
            report.removed_builds.as_slice(),
            report.removed_lockfiles.len()
        ),
        (3, ["dist".to_string()].as_slice(), 1)
    );
    assert!(
        report.acted()
            && report
                .note()
                .as_replaced_str()
                .starts_with("removed 3 installed tree(s); removed the lockfile; removed dist")
    );
    assert!(
        root.join("src/app.js").exists()
            && !root.join("node_modules").exists()
            && !root.join("package-lock.json").exists()
    );
}

#[test]
fn a_kept_folder_inside_a_tree_stays_and_is_named() {
    let sandbox = Isolated::new("installed-keep").unwrap();
    let root = sandbox.folder("repo").unwrap();
    sandbox
        .file("repo/node_modules/keep-me/k.js", b"k")
        .unwrap();
    sandbox.file("repo/node_modules/evil/e.js", b"e").unwrap();
    let kept = keep(&["./node_modules/keep-me/", "nothere", "../out"]);
    assert_eq!(
        kept_paths(&root, &kept),
        [root.join("node_modules/keep-me"), root.join("nothere")]
    );
    assert_eq!(unmatched_keep(&root, &kept), keep(&["nothere", "../out"]));
    let report = remove_confirmed(&root, &kept, false, None).unwrap();
    assert_eq!(report.operator_kept, keep(&["node_modules/keep-me"]));
    assert!(
        root.join("node_modules/keep-me/k.js").exists() && !root.join("node_modules/evil").exists()
    );
    assert!(
        report
            .note()
            .as_replaced_str()
            .contains("left in place as you asked: node_modules/keep-me")
    );
    assert!(fs::read_dir(root.join("node_modules")).unwrap().count() == 1);
}

#[test]
fn the_lockfile_stays_on_a_runner() {
    let sandbox = Isolated::new("installed-runner").unwrap();
    assert!(!lockfile_stays(sandbox.sandbox().env()));
    let on_a_runner =
        Environment::from_variables([("GITHUB_ACTIONS".to_string(), "true".to_string())].into());
    assert!(lockfile_stays(&on_a_runner));
}
