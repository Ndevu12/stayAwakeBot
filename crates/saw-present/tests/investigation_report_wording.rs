//! Tests that the clean-up and incident reports speak to the operator in plain words.

#[path = "../../saw-model/tests/support/investigation_fixture.rs"]
mod investigation_fixture;

use saw_model::documents::investigation::Investigation;
use saw_present::investigation_output::rendered_reports;

use investigation_fixture::investigation;

fn report(run: &Investigation, name: &str) -> String {
    rendered_reports(run).unwrap().into_iter().find(|(file, _)| *file == name).unwrap().1
}

#[test]
fn the_reports_ask_for_new_sign_in_passwords_and_keys_and_state_an_empty_risk_plainly() {
    let mut quiet = investigation();
    quiet.at_risk.clear();
    let runs = [investigation(), quiet];
    for (case, run) in runs.iter().enumerate() {
        for (name, text) in rendered_reports(run).unwrap() {
            let lowered = text.to_lowercase();
            assert!(!lowered.contains("token") && !lowered.contains("by saw's rules"), "case {case}: {name}");
        }
    }
    assert!(report(&runs[0], "cleanup.md").contains("sign in to GitHub"), "case 0: cleanup.md");
    assert!(report(&runs[1], "incident.md").contains("No additional risk was identified in the repositories investigated."), "case 1: incident.md");
}
