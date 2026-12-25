//! The question about a known-malicious package proposes each manifest's new text from the folder that holds it.

use std::cell::RefCell;
use std::fs;

use saw_act::fix::DependencyChooser;
use saw_model::finding::Finding;
use saw_model::fix_report::questions::{Answer, DependencyAnswer, Question, Resolver, TAKE_OUT};
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// Answers yes, keeping the new text proposed for each manifest.
#[derive(Default)]
struct Operator {
    proposed: Vec<(String, String)>,
}

impl Resolver for Operator {
    fn resolve(&mut self, question: &Question) -> Answer {
        let Question::Dependency(asked) = question else { panic!("only the package is asked about") };
        self.proposed.extend(asked.proposed.clone());
        Answer::Dependency(DependencyAnswer { action: TAKE_OUT.into() })
    }
}

fn declared_in(path: &str) -> Finding {
    serde_json::from_value(serde_json::json!({
        "signature_id": "malicious-package", "category": "c", "severity": "critical", "path": path, "description": "d", "remediation": "manual",
        "line": null, "evidence": null, "vector": null, "confidence": "confirmed", "related_paths": [], "payload_paths": [], "commit_sha": null,
        "refs": [], "composed_evidence": false, "advisory_only": false, "fix_advice": null, "fixed_version": null, "dependency_state": "malicious",
        "fix_command": null, "package": "evil@1.0.0", "package_name": "evil", "reference": null, "also_reads": [],
    }))
    .unwrap()
}

#[test]
fn each_manifest_is_proposed_from_the_folder_that_holds_it() {
    let isolated = Isolated::new("asks-each-manifest").unwrap();
    for (folder, manifest, name) in [("one", "Web/package.json", "big"), ("two", "web/package.json", "small")] {
        fs::create_dir_all(isolated.root().join(folder).join(manifest).parent().unwrap()).unwrap();
        let text = format!("{{\n  \"name\": \"{name}\",\n  \"dependencies\": {{\n    \"evil\": \"1.0.0\",\n    \"kept\": \"2\"\n  }}\n}}\n");
        fs::write(isolated.root().join(folder).join(manifest), text).unwrap();
    }
    let folder_of = |path: &SurrogateText| isolated.root().join(if path.view().is("Web/package.json") { "one" } else { "two" });
    let operator = RefCell::new(Operator::default());
    let chosen = DependencyChooser::default().choose(&[declared_in("Web/package.json"), declared_in("web/package.json")], &folder_of, Some(&operator));
    assert_eq!(chosen.len(), 1);
    let proposed = operator.into_inner().proposed;
    let named = |name: &str| proposed.iter().filter(|(_, text)| text.contains(name) && text.contains("kept") && !text.contains("evil")).map(|(path, _)| path.clone()).collect::<Vec<_>>();
    assert_eq!((named("\"big\""), named("\"small\"")), (vec!["Web/package.json".to_string()], vec!["web/package.json".to_string()]));
}
