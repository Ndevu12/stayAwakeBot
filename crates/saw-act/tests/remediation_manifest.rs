//! A known-malicious dependency is taken out of the manifests that declare it when the edit is exact.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use saw_act::remediation::manifest::{
    declared_malicious, drop_dependencies, drop_from_manifest, dropping, manifests_cleared,
    proposed_text,
};
use saw_model::finding::Finding;
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;

const MANIFEST: &str =
    "{\n  \"dependencies\": {\n    \"left\": \"1\",\n    \"evil\": \"^1.0.0\"\n  }\n}\n";

fn names(given: &[&str]) -> BTreeSet<SurrogateText> {
    given.iter().map(|name| SurrogateText::from(*name)).collect()
}

fn texts(given: &[&str]) -> Vec<SurrogateText> {
    given.iter().map(|name| SurrogateText::from(*name)).collect()
}

fn malicious(path: &str, name: &str, package: &str) -> Finding {
    let mut finding: Finding = serde_json::from_str(r#"{"signature_id": "dep", "category": "c", "severity": "high", "path": "p", "description": "d", "remediation": "manual", "line": null, "evidence": null, "vector": null, "confidence": "confirmed", "related_paths": [], "payload_paths": [], "commit_sha": null, "refs": [], "composed_evidence": false, "advisory_only": false, "fix_advice": null, "fixed_version": null, "dependency_state": "malicious", "fix_command": null, "package": null, "package_name": null, "reference": null, "also_reads": []}"#).unwrap();
    finding.path = path.into();
    finding.package_name = Some(name.into());
    finding.package = Some(package.to_string());
    finding
}

#[test]
fn the_entry_and_the_comma_before_it_go() {
    let sandbox = Isolated::new("manifest-text").unwrap();
    let out = drop_from_manifest(MANIFEST, &names(&["evil"])).unwrap();
    assert_eq!(
        out,
        "{\n  \"dependencies\": {\n    \"left\": \"1\"\n  }\n}\n"
    );
    assert_eq!(drop_from_manifest(MANIFEST, &names(&["absent"])), None);
    assert_eq!(
        drop_from_manifest(
            "{\"dependencies\": {\"evil\": \"1\", \"a\": \"1\"}}",
            &names(&["evil"])
        ),
        None
    );
    assert!(sandbox.root().is_dir());
}

#[test]
fn the_manifests_declaring_a_chosen_package_are_rewritten_and_cleared() {
    let sandbox = Isolated::new("manifest-rewrite").unwrap();
    let root = sandbox.folder("repo").unwrap();
    sandbox
        .file("repo/package.json", MANIFEST.as_bytes())
        .unwrap();
    sandbox
        .file("repo/a/package.json", MANIFEST.as_bytes())
        .unwrap();
    sandbox
        .file("repo/node_modules/evil/package.json", MANIFEST.as_bytes())
        .unwrap();
    let findings = [
        malicious("package.json", "evil", "evil@1.0.0"),
        malicious("a/package.json", "evil", "evil@2.0.0"),
    ];
    let declared = declared_malicious(&findings);
    assert_eq!(declared[&SurrogateText::from("evil")].versions, ["1.0.0", "2.0.0"]);
    let within = dropping(&findings, &names(&["evil"]));
    assert_eq!(
        within.keys().cloned().collect::<Vec<_>>(), texts(&["a/package.json", "package.json"])
    );
    let only_top: BTreeMap<SurrogateText, BTreeSet<SurrogateText>> = BTreeMap::from([("package.json".into(), names(&["evil"]))]);
    assert!(proposed_text(&root, &"package.json".into(), &names(&["evil"])).is_some());
    let rewritten = drop_dependencies(&root, &names(&["evil"]), Some(&only_top));
    assert_eq!(rewritten, texts(&["package.json"]));
    assert!(
        fs::read_to_string(root.join("a/package.json"))
            .unwrap()
            .contains("evil")
    );
    assert_eq!(
        manifests_cleared(&root, &findings, &rewritten), texts(&["package.json"])
    );
    assert_eq!(
        drop_dependencies(&root, &names(&["evil"]), None), texts(&["a/package.json"])
    );
    assert!(
        fs::read_to_string(root.join("node_modules/evil/package.json"))
            .unwrap()
            .contains("evil")
    );
}

#[test]
fn a_manifest_spelled_in_other_capitals_is_rewritten_under_its_own_name() {
    let sandbox = Isolated::new("manifest-capitals").unwrap();
    let root = sandbox.folder("repo").unwrap();
    sandbox.file("repo/Package.json", MANIFEST.as_bytes()).unwrap();
    let findings = [malicious("Package.json", "evil", "evil@1.0.0")];
    assert_eq!(declared_malicious(&findings)[&SurrogateText::from("evil")].manifests, texts(&["Package.json"]));
    assert_eq!(drop_dependencies(&root, &names(&["evil"]), None), texts(&["Package.json"]));
    assert!(!fs::read_to_string(root.join("Package.json")).unwrap().contains("evil"));
    let held: Vec<_> = fs::read_dir(&root).unwrap().map(|entry| entry.unwrap().file_name()).collect();
    assert_eq!(held, ["Package.json"]);
}

#[cfg(unix)]
#[test]
fn a_linked_manifest_is_never_rewritten() {
    let sandbox = Isolated::new("manifest-link").unwrap();
    let root = sandbox.folder("repo").unwrap();
    let outside = sandbox.file("outside.json", MANIFEST.as_bytes()).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("package.json")).unwrap();
    assert_eq!(
        proposed_text(&root, &"package.json".into(), &names(&["evil"])),
        None
    );
    assert!(drop_dependencies(&root, &names(&["evil"]), None).is_empty());
    assert_eq!(fs::read_to_string(&outside).unwrap(), MANIFEST);
}
