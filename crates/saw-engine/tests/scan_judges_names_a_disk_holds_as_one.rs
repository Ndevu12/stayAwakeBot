//! Tests that a scan judges every file git tracks where the disk takes two of their names for one, each under its own name.

#[allow(dead_code)]
mod support {
    pub mod judged_scans;
    pub mod real_repositories;
}

use std::fs;
use std::path::Path;

use saw_engine::judge::Judgement;
use saw_engine::planner::{HeldApart, PlannedTarget};
use saw_engine::policy::Switches;
use saw_model::judgement::Outcome;
use saw_platform::sandbox::Isolated;
use support::judged_scans::{judged_under, loader_line, repository, scanned};
use support::real_repositories::git;

/// Commit files under names a disk may hold as one, then check the commit out over the folder.
fn stored_and_checked_out(isolated: &Isolated, repo: &Path, files: &[(&str, &str)]) {
    for (name, text) in files {
        let held = isolated.file("content", text.as_bytes()).unwrap();
        let object = git(isolated, repo, &["hash-object", "-w", &held.display().to_string()]);
        git(isolated, repo, &["-c", "core.ignorecase=false", "update-index", "--add", "--cacheinfo", &format!("100644,{object},{name}")]);
    }
    git(isolated, repo, &["commit", "-q", "-m", "stored"]);
    git(isolated, repo, &["reset", "-q", "--hard"]);
}

fn paths_found(judged: &Judgement) -> Vec<String> {
    let mut paths: Vec<String> = judged.findings().iter().map(|finding| finding.path.with_surrogates_replaced()).collect();
    paths.sort();
    paths.dedup();
    paths
}

#[test]
fn a_payload_is_found_under_its_own_name_where_the_disk_shows_another_file_there() {
    let clean = "module.exports = 1;\n";
    for (at, (one, other)) in [("lib/Kit.js", "lib/kit.js"), ("Lib/kit.js", "lib/kit.js"), ("lib/KIT", "lib/kit/index.js")].into_iter().enumerate() {
        for payload in [one, other] {
            let isolated = Isolated::new(&format!("one-place-{at}")).unwrap();
            let repo = repository(&isolated);
            let text = |name: &str| if name == payload { loader_line() } else { clean.to_string() };
            stored_and_checked_out(&isolated, &repo, &[(one, &text(one)), (other, &text(other))]);
            let judged = scanned(&isolated, &repo);
            let (named, others): (Vec<String>, Vec<String>) = paths_found(&judged).into_iter().partition(|path| path == payload);
            assert_eq!((judged.outcome(), named), (Outcome::Infected, vec![payload.to_string()]), "{one} beside {other}");
            for path in others {
                assert_eq!(fs::read_to_string(repo.join(&path)).unwrap(), loader_line(), "{path} is named and holds no payload");
            }
        }
    }
}

#[test]
fn a_file_the_disk_spells_otherwise_is_found_once() {
    let isolated = Isolated::new("respelled").unwrap();
    let repo = repository(&isolated);
    stored_and_checked_out(&isolated, &repo, &[("Lib/one.js", "module.exports = 1;\n"), ("lib/kit.js", &loader_line())]);
    assert_eq!(paths_found(&scanned(&isolated, &repo)).len(), 1);
}

#[test]
fn a_file_a_fix_copy_cannot_hold_is_read_from_its_repository() {
    let isolated = Isolated::new("held-apart").unwrap();
    let repo = repository(&isolated);
    let object = git(&isolated, &repo, &["hash-object", "-w", &isolated.file("content", loader_line().as_bytes()).unwrap().display().to_string()]);
    let copy = isolated.folder("copy").unwrap();
    fs::write(copy.join("index.js"), "module.exports = 1;\n").unwrap();
    let judged = |object: &str| {
        let apart = HeldApart { path: "Index.js".into(), mode: "100644".into(), object: object.into() };
        judged_under(&isolated, "{}\n", Switches::default(), &|_| PlannedTarget::fix_copy(copy.clone(), repo.clone(), "main".into()).with_files_held_apart(vec![apart.clone()]))
    };
    assert_eq!(paths_found(&judged(&object)), ["Index.js"]);
    assert_eq!(judged(&object).hidden_on_disk(), ["Index.js".into()]);
    assert_ne!(judged(&"1".repeat(object.len())).outcome(), Outcome::Clean);
}
