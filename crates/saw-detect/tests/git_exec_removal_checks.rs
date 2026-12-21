//! The checks a remediation takes from the grading of what git runs: the value check before a value
//! is taken out, and the evidence a judgement is reported with.

use std::path::Path;

use saw_detect::matchers::content::Corroborators;
use saw_detect::matchers::git_exec_surface::{Judgement, Tier, evidence_of, payload_check_for, removable_payload_check};
use saw_detect::signatures::{Signature, load_signatures};
use saw_utils::encodings::surrogate_text::{SurrogateStr, SurrogateText};

const PAYLOAD: &str = concat!("glo", "bal['_V']='8-12';");

fn every() -> Vec<Signature> {
    load_signatures(None).expect("the packaged signatures load").every_signature().into_iter().cloned().collect()
}

#[test]
fn a_value_carrying_a_known_payload_is_removable_and_a_plain_one_is_not() {
    let corroborators = Corroborators::new(Box::new(|_| Ok(true)));
    let check = removable_payload_check(&every()).unwrap();
    assert!(check.reason(&format!("node -e \"{PAYLOAD}\""), &corroborators).unwrap().is_some());
    assert_eq!(check.reason("git credential-store", &corroborators).unwrap(), None);
}

#[test]
fn the_grading_check_finds_the_payload_on_a_command_line() {
    let corroborators = Corroborators::new(Box::new(|_| Ok(true)));
    let check = payload_check_for(&every(), false).unwrap();
    assert!(check.check(SurrogateStr::Text(&format!("node -e \"{PAYLOAD}\"")), &corroborators).unwrap().is_some());
}

#[test]
fn the_evidence_names_the_key_and_its_value() {
    let mut judgement = Judgement::new(Tier::Confirmed, Path::new("/r/.git/config"), "core.fsmonitor", "r".into());
    assert_eq!(evidence_of(&judgement), SurrogateText::from("core.fsmonitor"));
    judgement.value = Some(SurrogateText::from("run"));
    assert_eq!(evidence_of(&judgement), SurrogateText::from("core.fsmonitor = run"));
}
