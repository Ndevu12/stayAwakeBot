//! Tests that no push is blamed for a payload a ref holds that the push log does not explain, and that a
//! repository reads clean or to review after a complete reading alone.

#[allow(dead_code)]
mod support {
    pub mod investigation_facts;
}

use std::collections::{BTreeMap, BTreeSet};

use saw_domains::investigate::analyse::events::OVERWRITTEN_UNKNOWN;
use saw_domains::investigate::analyse::indicators::indicators;
use saw_domains::investigate::analyse::partial_reading::checked_repository;
use saw_domains::investigate::analyse::push_log::LoggedPush;
use saw_domains::investigate::analyse::repository::{Collected, investigated};
use saw_domains::investigate::analyse::spread::entry;
use saw_domains::investigate::analyse::states::proven_harm;
use saw_domains::investigate::analyse::stored::StoredBlobs;
use saw_engine::scan::{BlobFinding, JudgedBlob, StoredJudgement};
use saw_model::documents::investigation::{IndicatorKind, PushEffect, RepositoryInvestigation, RepositoryState, UnknownArrivalReason};
use saw_model::finding::Confidence;
use support::investigation_facts::{MemoryRepository, id, push};

const AT: &str = "2025-01-01T00:01:00Z";

fn stored(blobs: &[(&str, Confidence)], unread: &[&str]) -> StoredBlobs {
    let judged = |(name, confidence): &(&str, Confidence)| {
        let finding = BlobFinding { signature_id: format!("sig-{name}"), category: "code-loader".into(), confidence: *confidence, carrier: false };
        JudgedBlob { blob: id(name), paths: BTreeSet::from([format!("{name}.js")]), findings: vec![finding] }
    };
    StoredBlobs::of(&StoredJudgement { blobs: blobs.iter().map(judged).collect(), unread: unread.iter().map(|path| path.to_string()).collect(), enumerated: true })
}

fn payload() -> StoredBlobs {
    stored(&[("p", Confidence::Confirmed)], &[])
}

/// A root `c0` and `c1` adding the payload `p` on it.
fn infected() -> MemoryRepository {
    let mut repo = MemoryRepository::default();
    repo.commit("c0", &[], &["k"], &[&[("k", "README.md")]]);
    repo.commit("c1", &["c0"], &["k", "p"], &[&[("p", "postcss.config.mjs")]]);
    repo
}

fn investigate(name: &str, repo: &MemoryRepository, log: &[LoggedPush], stored: &StoredBlobs) -> RepositoryInvestigation {
    investigated(Collected { account: "acct", name, log, unretrievable: Vec::new() }, repo, stored).repository
}

fn unexplained(found: &RepositoryInvestigation) -> Vec<(UnknownArrivalReason, Option<String>)> {
    found.unknown_arrivals.iter().map(|arrival| (arrival.reason, arrival.place.clone())).collect()
}

fn accuses_no_one(found: &RepositoryInvestigation) {
    assert!(found.events.iter().all(|event| !event.pushed_a_payload() && event.first_arrival_of.is_empty()), "{:?}", found.events);
    let entry = entry(std::slice::from_ref(found)).expect("an entry");
    assert_eq!((entry.actor.clone(), entry.unknown.is_some()), (None, true), "{entry:?}");
}

#[test]
fn a_fast_forward_to_a_branch_the_log_never_shows_receiving_the_payload_accuses_no_one() {
    let mut repo = infected();
    repo.named("refs/heads/evil", "c1");
    repo.named("refs/heads/main", "c1");
    let found = investigate("app", &repo, &[push("push", "victim", AT, Some("c0"), Some("c1"))], &payload());
    accuses_no_one(&found);
    assert_eq!(found.events[0].effect, PushEffect::RePushed);
    assert_eq!(unexplained(&found), [(UnknownArrivalReason::OutsideTheLog, Some("refs/heads/evil".to_string()))]);
    assert_eq!(found.unknown_arrivals[0].by.as_deref(), Some(AT));
}

#[test]
fn creating_a_branch_from_a_branch_infected_before_the_log_accuses_no_one() {
    let mut repo = infected();
    repo.named("refs/heads/main", "c1");
    repo.named("refs/heads/feature", "c1");
    let mut created = push("branch_creation", "erin", AT, None, Some("c1"));
    created.reference = Some("refs/heads/feature".into());
    let found = investigate("app", &repo, &[created], &payload());
    accuses_no_one(&found);
    assert_eq!(unexplained(&found), [(UnknownArrivalReason::OutsideTheLog, Some("refs/heads/main".to_string()))]);
}

#[test]
fn merging_a_fork_pull_request_the_log_never_shows_accuses_no_one_and_exports_no_account() {
    let mut repo = infected();
    repo.commit("merged", &["c0", "c1"], &["k", "p"], &[&[("p", "postcss.config.mjs")], &[]]);
    repo.named("refs/pull/1/head", "c1");
    repo.named("refs/heads/main", "merged");
    let found = investigate("app", &repo, &[push("push", "frank", AT, Some("c0"), Some("merged"))], &payload());
    accuses_no_one(&found);
    assert_eq!(unexplained(&found), [(UnknownArrivalReason::OutsideTheLog, Some("refs/pull/1/head".to_string()))]);
    let exported = indicators(&[found], &BTreeMap::new());
    assert!(exported.iter().all(|indicator| indicator.kind != IndicatorKind::Actor), "{exported:?}");
    let blob = exported.iter().find(|indicator| indicator.kind == IndicatorKind::GitBlob).expect("the blob");
    assert_eq!(blob.first_seen, None);
}

#[test]
fn a_repository_infected_before_an_empty_log_keeps_a_later_push_elsewhere_from_being_the_entry() {
    let mut repo = infected();
    repo.named("refs/heads/main", "c1");
    let silent = investigate("silent", &repo, &[], &payload());
    assert_eq!(unexplained(&silent), [(UnknownArrivalReason::OutsideTheLog, Some("refs/heads/main".to_string()))]);
    let pushed = investigate("pushed", &repo, &[push("push", "bob", AT, Some("c0"), Some("c1"))], &payload());
    assert!(pushed.events[0].pushed_a_payload(), "{:?}", pushed.events);
    let found = entry(&[pushed.clone(), silent.clone()]).expect("an entry");
    assert_eq!((found.actor, found.unknown, found.repository.as_str(), found.time.as_str()), (None, Some(UnknownArrivalReason::OutsideTheLog), "silent", AT));
    let blob = indicators(&[pushed, silent], &BTreeMap::new()).into_iter().find(|indicator| indicator.kind == IndicatorKind::GitBlob).expect("the blob");
    assert_eq!(blob.first_seen, None);
}

#[test]
fn a_logged_commit_missing_from_the_copy_keeps_a_repository_with_nothing_carried_from_reading_clean() {
    let mut repo = infected();
    repo.named("refs/heads/main", "c0");
    let found = investigate("app", &repo, &[push("force_push", "dev", AT, Some("gone"), Some("c0"))], &stored(&[], &[]));
    assert_eq!(found.events[0].unknown.as_deref(), Some(OVERWRITTEN_UNKNOWN));
    assert_eq!((found.state, found.not_checked.as_deref()), (RepositoryState::NotChecked, Some("its reading is incomplete: 1 commits the push log names are missing from its copy")));
}

#[test]
fn files_to_review_with_unread_versions_could_not_be_checked() {
    let mut repo = infected();
    repo.named("refs/heads/main", "c0");
    let found = investigate("app", &repo, &[], &stored(&[("r", Confidence::Heuristic)], &["a.bin", "b.bin"]));
    assert_eq!((found.state, found.not_checked.as_deref()), (RepositoryState::NotChecked, Some("its reading is incomplete: 2 stored versions could not be read; 1 stored files need review")));
}

#[test]
fn a_push_from_a_stale_clone_after_a_clean_up_overwrote_an_unlogged_payload_accuses_no_one() {
    let mut repo = infected();
    repo.commit("cleaned", &["c0"], &["k", "m"], &[&[("m", "notes.md")]]);
    repo.commit("stale", &["c1"], &["k", "p", "n"], &[&[("n", "new.md")]]);
    repo.named("refs/heads/main", "stale");
    let mut unrelated = push("branch_creation", "dev", "2025-01-01T00:00:00Z", None, Some("c0"));
    unrelated.reference = Some("refs/heads/docs".into());
    let log = [unrelated, push("force_push", "cleaner5", AT, Some("c1"), Some("cleaned")), push("force_push", "alice5", "2025-01-01T00:02:00Z", Some("cleaned"), Some("stale"))];
    let found = investigate("app", &repo, &log, &payload());
    accuses_no_one(&found);
    assert_eq!(found.events.iter().map(|event| event.effect).collect::<Vec<_>>(), [PushEffect::None, PushEffect::RemovedFromTip, PushEffect::RePushed]);
    let arrivals: Vec<(UnknownArrivalReason, Option<&str>)> = found.unknown_arrivals.iter().map(|arrival| (arrival.reason, arrival.by.as_deref())).collect();
    assert_eq!(arrivals, [(UnknownArrivalReason::BeforeAPush, Some(AT))]);
}

#[test]
fn a_pull_request_or_tag_explains_a_payload_only_when_built_later_on_the_push_that_held_it() {
    let log = [push("push", "alice6", AT, Some("c0"), Some("c1"))];
    let with = |place: &str, commit: &str| {
        let mut held = infected();
        held.commit("later", &["c1"], &["k", "p", "n"], &[&[("n", "new.md")]]);
        held.named("refs/heads/main", "c1");
        held.named(place, commit);
        investigate("app", &held, &log, &payload())
    };
    let fork = with("refs/pull/1/head", "c1");
    accuses_no_one(&fork);
    assert_eq!(unexplained(&fork), [(UnknownArrivalReason::OutsideTheLog, Some("refs/pull/1/head".to_string()))]);
    let tagged_on_it = with("refs/tags/v1", "c1");
    assert_eq!(unexplained(&tagged_on_it), [(UnknownArrivalReason::OutsideTheLog, Some("refs/tags/v1".to_string()))]);
    for (place, commit) in [("refs/tags/v1", "later"), ("refs/pull/2/head", "later")] {
        let built_later = with(place, commit);
        assert!(built_later.unknown_arrivals.is_empty() && built_later.events[0].pushed_a_payload(), "{place}: {built_later:?}");
    }
}

#[test]
fn a_logged_commit_missing_from_the_copy_counts_whatever_else_its_push_could_not_give() {
    let mut repo = infected();
    repo.named("refs/heads/main", "c0");
    let log = [push("push", "dev", "2026-06-02 10:00", Some("c0"), Some("gone")), push("force_push", "dev", "yesterday", Some("lost"), Some("c0"))];
    let found = investigate("app", &repo, &log, &stored(&[], &[]));
    assert_eq!((found.state, found.not_checked.as_deref()), (RepositoryState::NotChecked, Some("its reading is incomplete: 2 commits the push log names are missing from its copy")));
}

#[test]
fn only_infected_content_outranks_an_incomplete_reading() {
    for (state, kept) in [(RepositoryState::ResidueOnly, true), (RepositoryState::InfectedNow, true), (RepositoryState::Review, false), (RepositoryState::Clean, false)] {
        assert_eq!(proven_harm(state), kept, "{state:?}");
    }
}

#[test]
fn a_deletion_with_no_readable_time_of_a_branch_that_held_the_payload_accuses_no_one() {
    let mut repo = infected();
    repo.named("refs/heads/main", "c1");
    let mut deletion = push("branch_deletion", "dev", "yesterday", Some("c1"), None);
    deletion.reference = Some("refs/heads/old".into());
    let log = [push("branch_creation", "dev", "2025-01-01T00:00:00Z", None, Some("c0")), push("push", "mallory", AT, Some("c0"), Some("c1")), deletion];
    accuses_no_one(&investigate("one", &repo, &log, &payload()));
}

#[test]
fn a_question_git_could_not_answer_keeps_the_proven_harm_and_accuses_no_one() {
    let mut repo = infected();
    repo.commit("c2", &[], &["p"], &[&[("p", "postcss.config.mjs")]]);
    repo.named("refs/heads/main", "c1");
    repo.named("refs/tags/v1", "c2");
    repo.unreadable("c2");
    let log = [push("branch_creation", "dev", "2025-01-01T00:00:00Z", None, Some("c0")), push("push", "mallory", AT, Some("c0"), Some("c1"))];
    assert!(investigate("one", &repo, &log, &payload()).events.iter().any(|event| event.pushed_a_payload()), "case 0: the facts alone blame a push");
    let done = checked_repository(Collected { account: "acct", name: "one", log: &log, unretrievable: Vec::new() }, &repo, &payload()).expect("case 1: harm proven");
    assert_eq!((done.repository.state, done.repository.partly_read.is_some()), (RepositoryState::InfectedNow, true), "case 1");
    accuses_no_one(&done.repository);
    assert!(indicators(std::slice::from_ref(&done.repository), &BTreeMap::new()).iter().all(|indicator| indicator.kind != IndicatorKind::Actor), "case 1");
}
