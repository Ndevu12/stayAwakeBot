//! A scan audits the dependencies of a manifest whose name is `package.json` in other letter case.

#[allow(dead_code)]
mod support {
    pub mod judged_scans;
    pub mod real_repositories;
}

use std::fs;

use saw_model::judgement::Outcome;
use saw_platform::sandbox::Isolated;
use support::judged_scans::{repository, scanned};

const MALICIOUS: &str = r#"{"name": "demo", "version": "1.0.0", "dependencies": {"html-to-gutenberg": "4.2.11"}}"#;

#[test]
fn a_malicious_dependency_in_a_manifest_in_other_capitals_is_found_once_in_each_file() {
    for (at, names) in [vec!["Package.json"], vec!["package.json", "Package.json"]].into_iter().enumerate() {
        let isolated = Isolated::new(&format!("manifest-capitals-{at}")).unwrap();
        let repo = repository(&isolated);
        names.iter().for_each(|name| fs::write(repo.join(name), MALICIOUS).unwrap());
        let mut held: Vec<String> = fs::read_dir(&repo).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap()).filter(|name| name.eq_ignore_ascii_case("package.json")).collect();
        held.sort();
        let judged = scanned(&isolated, &repo);
        let mut found: Vec<String> = judged.findings().iter().filter(|finding| finding.signature_id == "malicious-dependency").map(|finding| finding.path.with_surrogates_replaced()).collect();
        found.sort();
        assert_eq!((judged.outcome(), found), (Outcome::Infected, held), "{names:?}");
    }
}
