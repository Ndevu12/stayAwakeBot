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
