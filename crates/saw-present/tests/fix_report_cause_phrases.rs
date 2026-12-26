//! Tests that each reason `saw fix amend` gives is said in the operator's words.

use saw_model::fix_report::cause::Cause;
use saw_present::fix_report::cause_phrases::phrase;

#[test]
fn no_reason_speaks_of_a_credential_a_token_or_a_scope() {
    for cause in Cause::ALL {
        let said = phrase(*cause).to_lowercase();
        assert!(!["credential", "token", "scope"].iter().any(|word| said.contains(word)), "{cause:?}: {said}");
    }
}

#[test]
fn a_repository_with_no_github_origin_is_said_to_have_no_github_remote() {
    assert_eq!(phrase(Cause::NoRemote), "no GitHub remote");
}

#[test]
fn an_amend_with_no_sign_in_names_the_commands_that_sign_in() {
    let said = phrase(Cause::NoCredential);
    assert!(said.starts_with("not signed in to GitHub") && said.contains("`gh auth login`") && said.contains("`saw auth app register`"), "{said}");
}
