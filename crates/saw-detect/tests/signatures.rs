use saw_detect::matchers::MATCHER_NAMES;
use saw_detect::signatures::{load_signatures, runs_on_this_machine, signatures_from_text};

#[test]
fn the_packaged_database_loads_and_names_only_known_matchers() {
    let signatures = load_signatures(None).expect("the packaged database loads");
    assert!(!signatures.every_signature().is_empty());
    assert!(signatures.groups().iter().all(|(matcher, _)| MATCHER_NAMES.contains(&matcher.as_str())));
    assert!(!runs_on_this_machine().expect("loads").is_empty());
}

#[test]
fn a_duplicate_id_is_refused() {
    let entry = "  - {id: a, category: c, severity: high, matcher: content, description: d, confidence: confirmed}\n";
    let refused = signatures_from_text(&format!("signatures:\n{entry}{entry}"), "test").expect_err("refused");
    assert_eq!(refused.0, "Duplicate signature id: a");
}

#[test]
fn a_committed_credential_in_a_configuration_default_is_a_weakness() {
    let signatures = load_signatures(None).expect("the packaged database loads");
    let every = signatures.every_signature();
    let credential = every.iter().find(|signature| signature.id() == "config-credential-default").expect("the signature is packaged");
    assert_eq!(credential.text("claim"), Some("weakness"));
}

#[test]
fn every_committed_or_logged_credential_signature_is_a_weakness() {
    let signatures = load_signatures(None).expect("the packaged database loads");
    let (shapes, logged) = (signatures.for_matcher("credential-shape"), signatures.for_matcher("logged-credential"));
    assert_eq!((shapes.len(), logged.len()), (14, 1));
    for signature in shapes.iter().chain(logged) {
        assert_eq!(signature.text("claim"), Some("weakness"), "{}", signature.id());
    }
}

#[test]
fn each_weak_workflow_setting_is_a_weakness() {
    let signatures = load_signatures(None).expect("the packaged database loads");
    let every = signatures.every_signature();
    for id in [
        "workflow-unpinned-action",
        "workflow-unpinned-github-action",
        "workflow-registry-personal-token",
        "workflow-setup-java-secret-value",
        "workflow-checkout-keeps-token",
        "workflow-no-permissions",
        "workflow-publishes-from-pull-request",
        "workflow-secret-build-argument",
    ] {
        let signature = every.iter().find(|signature| signature.id() == id).unwrap_or_else(|| panic!("{id} is packaged"));
        assert_eq!(signature.text("claim"), Some("weakness"), "{id}");
        assert_eq!(signature.matcher(), "workflow-yaml", "{id}");
    }
}

#[test]
fn only_settings_and_list_lines_a_merge_recreates_are_carriers_and_a_carrier_must_be_true() {
    let signatures = load_signatures(None).expect("the packaged database loads");
    let mut carriers: Vec<String> = signatures.every_signature().iter().filter(|signature| signature.is_a_carrier()).map(|signature| signature.id()).collect();
    carriers.sort();
    assert_eq!(carriers, ["gitignore-autopush-markers", "npm-lifecycle-agent-approval-disabled", "npm-lifecycle-dropper", "vscode-allow-automatic-tasks"]);
    let text = "signatures:\n  - id: x\n    category: c\n    severity: high\n    matcher: content\n    description: d\n    confidence: confirmed\n    carrier: yes please\n";
    assert!(signatures_from_text(text, "test").is_err());
}

#[test]
fn each_weak_container_setting_is_a_weakness() {
    let signatures = load_signatures(None).expect("the packaged database loads");
    let every = signatures.every_signature();
    for (id, matcher) in [
        ("dockerfile-credential-build-variable", "dockerfile"),
        ("dockerfile-runs-as-root", "dockerfile"),
        ("dockerfile-mutable-base-image", "dockerfile"),
        ("kubernetes-container-may-run-as-root", "kubernetes-yaml"),
        ("kubernetes-privileged-container", "kubernetes-yaml"),
        ("kubernetes-privilege-escalation", "kubernetes-yaml"),
        ("kubernetes-mutable-image", "kubernetes-yaml"),
        ("kubernetes-capabilities-not-dropped", "kubernetes-yaml"),
        ("kubernetes-no-seccomp-profile", "kubernetes-yaml"),
        ("kubernetes-credential-in-env", "kubernetes-yaml"),
        ("compose-credential-build-argument", "compose-yaml"),
        ("compose-credential-in-environment", "compose-yaml"),
    ] {
        let signature = every.iter().find(|signature| signature.id() == id).unwrap_or_else(|| panic!("{id} is packaged"));
        assert_eq!(signature.text("claim"), Some("weakness"), "{id}");
        assert_eq!(signature.text("confidence"), Some("heuristic"), "{id}");
        assert_eq!(signature.matcher(), matcher, "{id}");
    }
}

#[test]
fn a_claim_other_than_a_weakness_is_refused() {
    let text = "signatures:\n  - id: x\n    category: c\n    severity: high\n    matcher: content\n    description: d\n    confidence: heuristic\n    claim: harmless\n";
    assert!(signatures_from_text(text, "test").is_err());
}
