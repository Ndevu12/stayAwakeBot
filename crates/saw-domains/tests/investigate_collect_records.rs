//! Tests that a collection keeps what GitHub already holds, one owner folder and the accounts whose
//! repositories could not be listed.

#[allow(dead_code)]
mod support {
    pub mod fixture_github;
}

use saw_domains::investigate::collect::{ActivitySource, CollectRun, collect_accounts, verify_evidence};
use saw_platform::network::github::repositories::Account;
use saw_platform::sandbox::Isolated;
use saw_utils::data_value::Value;
use support::fixture_github::{FixtureGithub, SLUG, collect, infected_repository, must};

#[test]
fn a_recovery_ref_github_already_holds_is_kept_and_the_collection_still_completes() {
    for (case, pinned_elsewhere) in [(1, true), (2, false)] {
        let isolated = Isolated::new(&format!("investigate-collect-standing-pin-{case}")).unwrap();
        let mut github = FixtureGithub::new(&isolated);
        let (erased, pulled) = infected_repository(&isolated, &mut github);
        let standing = if pinned_elsewhere { &pulled } else { &erased };
        must(&github.git, github.origin(SLUG), &["update-ref", &format!("refs/recovered/{erased}"), standing]);
        let (collected, evidence, _) = collect(&isolated, &github, &[SLUG]);
        let record = &collected.repositories[0].1;
        assert!(record.failure.is_none(), "case {case}: {record:?}");
        let heads = must(&github.git, &evidence, &["bundle", "list-heads", "your-org/your-repo.bundle"]);
        assert!(heads.contains(&format!("{standing} refs/recovered/{erased}")), "case {case}: {heads}");
        assert_eq!(heads.contains(&format!("{erased} refs/recovered/{erased}-1")), pinned_elsewhere, "case {case}: {heads}");
    }
}

#[test]
fn an_owner_github_spells_in_another_case_is_collected_under_one_folder() {
    let isolated = Isolated::new("investigate-collect-owner-case").unwrap();
    let mut github = FixtureGithub::new(&isolated);
    infected_repository(&isolated, &mut github);
    github.origins[0].0 = "Your-Org/your-repo".into();
    let evidence = isolated.folder("out").unwrap().join("evidence");
    let mirrors = isolated.sandbox().scratch().new_dir("an investigation", None).unwrap();
    let run = CollectRun { saw_version: "9.9.9", collected_at: "2026-12-31T00:00:00Z", evidence: &evidence, mirrors: &mirrors };
    let collected = collect_accounts(&github, &github, &[Account::Organization("your-org")], &[], &run, &mut |_: &str| {}).unwrap();
    assert!(collected.manifest.files.iter().all(|file| file.path.starts_with("your-org/")), "case 1: a file was kept outside the owner's folder");
    assert!(verify_evidence(&evidence).is_ok(), "case 1");
}

/// A GitHub whose account listing fails.
struct UnlistedGithub;

impl ActivitySource for UnlistedGithub {
    fn repositories(&self, _: Account<'_>) -> Result<Vec<String>, String> {
        Err("GitHub API error: 502".into())
    }

    fn activity(&self, _: &str) -> Result<Vec<Value>, String> {
        Err("GitHub API error: 502".into())
    }
}

#[test]
fn an_account_whose_repositories_could_not_be_listed_is_kept_in_the_manifest() {
    let isolated = Isolated::new("investigate-collect-unlisted").unwrap();
    let github = FixtureGithub::new(&isolated);
    let evidence = isolated.folder("out").unwrap().join("evidence");
    let mirrors = isolated.sandbox().scratch().new_dir("an investigation", None).unwrap();
    let run = CollectRun { saw_version: "9.9.9", collected_at: "2026-12-31T00:00:00Z", evidence: &evidence, mirrors: &mirrors };
    let collected = collect_accounts(&UnlistedGithub, &github, &[Account::Organization("Your-Org")], &[], &run, &mut |_: &str| {}).unwrap();
    let unlisted: Vec<(&str, &str)> = collected.manifest.unlisted_accounts.iter().map(|unlisted| (unlisted.account.as_str(), unlisted.reason.as_str())).collect();
    assert_eq!(unlisted, [("your-org", "GitHub API error: 502")], "case 1");
    let verified = verify_evidence(&evidence).expect("case 1: the evidence verifies");
    assert_eq!(verified.manifest.unlisted_accounts.len(), 1, "case 1");
}
