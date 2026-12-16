use saw_detect::matchers::base::globs_ok;
use saw_detect::matchers::content::{Corroborators, matching_signatures};
use saw_platform::deadline::Deadline;
use saw_utils::patterns::{Pattern, PatternError};
use saw_detect::signatures::{Signature, signatures_from_text};

fn signature(fields: &str) -> Signature {
    let text = format!("signatures:\n  - {{id: a, category: c, severity: high, matcher: content, description: d, confidence: confirmed, {fields}}}\n");
    signatures_from_text(&text, "test").expect("loads").every_signature()[0].clone()
}

#[test]
fn a_pattern_holding_a_lone_surrogate_is_refused_never_passed_over() {
    assert!(matches!(signature(r#"pattern: "x\ud800""#).pattern(), Err(PatternError::Unsupported(_))));
    assert_eq!(signature(r#"pattern: "x""#).pattern(), Ok(Some("x")));
}

#[test]
fn file_globs_holding_a_lone_surrogate_keep_their_other_characters() {
    assert!(globs_ok("src/a.js", &signature(r#"file_globs: "*\ud800""#)));
    assert!(!globs_ok("src/a.js", &signature(r#"file_globs: "q\ud800""#)));
}

#[test]
fn a_prefilter_holding_a_lone_surrogate_holds_its_signature_back() {
    let pattern = Pattern::ignoring_case("evil").expect("compiles");
    let corroborators = Corroborators::new(Box::new(|_| Ok(true)));
    let held = signature(r#"pattern: evil, prefilter: "\ud800""#);
    assert!(matching_signatures("evil", &[(&held, &pattern)], &corroborators, Deadline::none()).expect("answers").is_empty());
    let plain = signature("pattern: evil, prefilter: ev");
    assert_eq!(matching_signatures("evil", &[(&plain, &pattern)], &corroborators, Deadline::none()).expect("answers").len(), 1);
}
