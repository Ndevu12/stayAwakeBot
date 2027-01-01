//! Tests for the investigation rules over git facts held in memory: carrying commits, ref and
//! repository states, and each push's effect.

#[allow(dead_code)]
mod support {
    pub mod investigation_facts;
}

use std::collections::{BTreeMap, BTreeSet};

use saw_domains::investigate::analyse::events::{OVERWRITTEN_UNKNOWN, PUSHED_UNKNOWN, TIME_UNREADABLE};
use saw_domains::investigate::analyse::indicators::indicators;
use saw_domains::investigate::analyse::push_log::LoggedPush;
use saw_domains::investigate::analyse::repository::{Collected, investigated};
use saw_domains::investigate::analyse::spread::entry;
use saw_domains::investigate::analyse::stored::StoredBlobs;
use saw_engine::scan::{BlobFinding, JudgedBlob, StoredJudgement};
use saw_model::documents::investigation::{IndicatorKind, PushEffect, RepositoryInvestigation, RepositoryState, UnknownArrivalReason};
use saw_model::finding::Confidence;
use support::investigation_facts::{MemoryRepository, id, push};

/// Give blob `name` judged once at this confidence, by a carrier's signature when `carrier`.
fn judged(name: &str, confidence: Confidence, carrier: bool) -> JudgedBlob {
    let finding = BlobFinding { signature_id: format!("sig-{name}"), category: "code-loader".into(), confidence, carrier };
    JudgedBlob { blob: id(name), paths: BTreeSet::from([format!("{name}.js")]), findings: vec![finding] }
}

/// Judge blob `p` a confirmed payload, `t` a worm's trace and `r` a blob to review, with these others.
fn stored_with(others: Vec<JudgedBlob>) -> StoredBlobs {
    let blobs = [judged("p", Confidence::Confirmed, false), judged("t", Confidence::Residue, false), judged("r", Confidence::Heuristic, false)].into_iter().chain(others).collect();
    StoredBlobs::of(&StoredJudgement { blobs, unread: BTreeSet::new(), enumerated: true })
}

fn stored() -> StoredBlobs {
    stored_with(Vec::new())
}

/// A root `c0`, `c1` adding the payload, `c2` removing it, `c1b` rewriting `c1`, `c3` adding a trace.
fn history() -> MemoryRepository {
    let mut repo = MemoryRepository::default();
    repo.commit("c0", &[], &["k"], &[&[("k", "README.md")]]);
    repo.commit("c1", &["c0"], &["k", "p"], &[&[("p", "postcss.config.mjs")]]);
    repo.commit("c2", &["c1"], &["k"], &[&[]]);
    repo.commit("c1b", &["c0"], &["k", "p"], &[&[("p", "postcss.config.mjs")]]);
    repo.commit("c3", &["c2"], &["k", "t"], &[&[("t", ".gitignore")]]);
    repo
}

fn investigate(repo: &MemoryRepository, log: &[LoggedPush], stored: &StoredBlobs) -> RepositoryInvestigation {
    investigated(Collected { account: "acct", name: "app", log, unretrievable: Vec::new() }, repo, stored).repository
}

fn effects(found: &RepositoryInvestigation) -> Vec<PushEffect> {
    found.events.iter().map(|event| event.effect).collect()
}

#[test]
fn a_payload_arrives_is_removed_and_is_pushed_again() {
    let mut repo = history();
    repo.named("refs/heads/main", "c1b");
    let log = [
        push("force_push", "c", "2025-01-01T00:03:00Z", Some("c2"), Some("c1b")),
        push("push", "a", "2025-01-01T00:01:00Z", Some("c0"), Some("c1")),
        push("push", "b", "2025-01-01T00:02:00Z", Some("c1"), Some("c2")),
    ];
    let found = investigate(&repo, &log, &stored());
    assert_eq!(effects(&found), [PushEffect::NewPayload, PushEffect::RemovedFromTip, PushEffect::RePushed]);
    let arrival = &found.events[0];
    assert_eq!((arrival.first_arrival_of.clone(), arrival.brought_commits.clone(), arrival.new_payload), (vec![id("p")], vec![id("c1")], true));
    assert_eq!((found.events[1].before_tip_carries, found.events[1].after_tip_carries), (Some(true), Some(false)));
    assert_eq!(found.events[2].brought_commits, [id("c1b")]);
    assert_eq!(found.carrying_commits.iter().map(|commit| commit.commit.clone()).collect::<Vec<_>>(), [id("c1"), id("c1b"), id("c3")]);
    assert_eq!(found.state, RepositoryState::InfectedNow);
    assert_eq!(found.push_log_from.as_deref(), Some("2025-01-01T00:01:00Z"));
}

#[test]
fn a_trace_alone_is_carrier_edits_and_traces_at_tip() {
    let mut repo = history();
    repo.named("refs/heads/main", "c3");
    let found = investigate(&repo, &[push("push", "a", "2025-01-01T00:04:00Z", Some("c2"), Some("c3"))], &stored());
    assert_eq!(effects(&found), [PushEffect::NewCarrierEditsOnly]);
    assert!(!found.events[0].new_payload);
    assert_eq!(found.state, RepositoryState::TracesAtTip);
}

#[test]
fn a_first_arrival_by_a_merge_kind_may_copy_an_older_push() {
    let mut repo = history();
    repo.named("refs/heads/main", "c2");
    let found = investigate(&repo, &[push("pr_merge", "a", "2025-01-01T00:01:00Z", Some("c0"), Some("c1"))], &stored());
    assert_eq!(effects(&found), [PushEffect::NewContentViaMerge]);
    assert_eq!(found.state, RepositoryState::CompromisedHistory);
}

#[test]
fn deleting_an_infected_branch_is_named() {
    let mut repo = history();
    repo.named("refs/pull/7/head", "c1");
    let found = investigate(&repo, &[push("branch_deletion", "a", "2025-01-01T00:05:00Z", Some("c1"), None)], &stored());
    assert_eq!(effects(&found), [PushEffect::DeletedInfectedBranch]);
    assert_eq!(found.state, RepositoryState::ResidueOnly);
    assert_eq!(found.refs.len(), 1);
    assert!(found.refs[0].history_carries && found.refs[0].tip_blobs == [id("p")]);
}

#[test]
fn a_payload_whose_first_push_could_not_be_fully_read_has_an_unknown_arrival_and_no_later_push_brings_it() {
    let mut repo = history();
    repo.commit("f0", &["c0"], &["k"], &[&[]]);
    repo.commit("merged", &["f0", "c1"], &["k", "p"], &[&[("p", "postcss.config.mjs")], &[]]);
    let log = [
        push("force_push", "alice", "2025-01-01T00:01:00Z", Some("gone"), Some("c1")),
        push("push", "b", "2025-01-01T00:02:00Z", Some("c1"), Some("lost")),
        push("push", "bob", "2025-01-01T00:03:00Z", Some("f0"), Some("merged")),
    ];
    let found = investigate(&repo, &log, &stored());
    assert_eq!(found.events[0].unknown.as_deref(), Some(OVERWRITTEN_UNKNOWN));
    assert_eq!(found.events[1].unknown.as_deref(), Some(PUSHED_UNKNOWN));
    assert_eq!(effects(&found), [PushEffect::None, PushEffect::None, PushEffect::RePushed]);
    assert!(found.events.iter().all(|event| event.first_arrival_of.is_empty() && !event.pushed_a_payload()), "{:?}", found.events);
    let arrivals: Vec<(String, UnknownArrivalReason, Option<&str>)> = found.unknown_arrivals.iter().map(|arrival| (arrival.blob.clone(), arrival.reason, arrival.by.as_deref())).collect();
    assert_eq!(arrivals, [(id("p"), UnknownArrivalReason::PushPartlyRead, Some("2025-01-01T00:01:00Z"))]);
    let entry = entry(&[found]).expect("an entry");
    assert_eq!((entry.unknown, entry.actor, entry.time.as_str()), (Some(UnknownArrivalReason::PushPartlyRead), None, "2025-01-01T00:01:00Z"));
}

#[test]
fn a_payload_already_there_when_the_push_log_begins_accuses_no_one() {
    let mut repo = history();
    repo.named("refs/heads/main", "c3");
    let found = investigate(&repo, &[push("push", "bob", "2025-01-01T00:04:00Z", Some("c1"), Some("c3"))], &stored());
    assert!(!found.events[0].pushed_a_payload() && found.events[0].first_arrival_of == [id("t")], "{:?}", found.events);
    let arrivals: Vec<(String, UnknownArrivalReason, Option<&str>)> = found.unknown_arrivals.iter().map(|arrival| (arrival.blob.clone(), arrival.reason, arrival.by.as_deref())).collect();
    assert_eq!(arrivals, [(id("p"), UnknownArrivalReason::BeforeTheLog, Some("2025-01-01T00:04:00Z"))]);
    let entry = entry(&[found]).expect("an entry");
    assert_eq!((entry.unknown, entry.actor), (Some(UnknownArrivalReason::BeforeTheLog), None));
}

#[test]
fn a_merge_carries_only_what_is_new_against_every_parent() {
    let mut repo = history();
    repo.commit("side", &["c0"], &["k"], &[&[]]);
    repo.commit("forged", &["c2", "side"], &["k", "p"], &[&[("p", "a.js")], &[("p", "a.js")]]);
    repo.commit("honest", &["c2", "c1b"], &["k", "p"], &[&[("p", "postcss.config.mjs")], &[]]);
    let carriers: Vec<(String, bool)> = investigate(&repo, &[], &stored()).carrying_commits.iter().map(|commit| (commit.commit.clone(), commit.forged_merge)).collect();
    assert_eq!(carriers, [(id("c1"), false), (id("c1b"), false), (id("c3"), false), (id("forged"), true)]);
}

#[test]
fn a_repository_with_nothing_carried_is_review_or_clean() {
    let mut repo = history();
    repo.named("refs/heads/main", "c0");
    let review = StoredBlobs { review: stored().review, ..StoredBlobs::default() };
    let found = investigate(&repo, &[push("push", "a", "2025-01-01T00:01:00Z", Some("c0"), Some("c1"))], &review);
    assert_eq!((found.state, effects(&found)), (RepositoryState::Review, vec![PushEffect::None]));
    assert_eq!(found.review_blobs.iter().map(|blob| (blob.blob.clone(), blob.confirmed, blob.bytes)).collect::<Vec<_>>(), [(id("r"), false, Some(10))]);
    assert_eq!(found.events[0].before_tip_carries, None);
    assert_eq!(investigate(&repo, &[], &StoredBlobs::default()).state, RepositoryState::Clean);
}

#[test]
fn unread_versions_keep_a_repository_from_reading_clean_and_an_unlisted_history_counts_as_one() {
    let judgement = StoredJudgement { blobs: Vec::new(), unread: BTreeSet::from(["app/big.bin".to_string()]), enumerated: true };
    let stored = StoredBlobs::of(&judgement);
    let mut repo = history();
    repo.named("refs/heads/main", "c0");
    let found = investigate(&repo, &[], &stored);
    assert_eq!((found.state, found.unread_versions), (RepositoryState::NotChecked, 1));
    assert_eq!(found.not_checked.as_deref(), Some("its reading is incomplete: 1 stored versions could not be read"));
    assert_eq!(StoredBlobs::of(&StoredJudgement { enumerated: false, ..StoredJudgement::default() }).unread_versions, 1);
}

#[test]
fn a_push_whose_time_is_not_rfc3339_is_kept_as_unknown_and_never_first() {
    let mut repo = history();
    repo.named("refs/heads/main", "c1");
    let log = [push("push", "a", "yesterday", Some("c0"), Some("c1")), push("push", "b", "2025-01-01T00:05:00Z", Some("c0"), Some("c1"))];
    let found = investigate(&repo, &log, &stored());
    let times: Vec<(&str, Option<&str>)> = found.events.iter().map(|event| (event.time.as_str(), event.unknown.as_deref())).collect();
    assert_eq!(times, [("2025-01-01T00:05:00Z", None), ("yesterday", Some(TIME_UNREADABLE))]);
    assert!(found.events.iter().all(|event| event.first_arrival_of.is_empty() && !event.new_payload), "{:?}", found.events);
    assert_eq!(found.unknown_arrivals.iter().map(|arrival| (arrival.reason, arrival.by.as_deref())).collect::<Vec<_>>(), [(UnknownArrivalReason::PushPartlyRead, Some("2025-01-01T00:05:00Z"))]);
}

#[test]
fn a_tag_whose_tip_holds_the_payload_makes_the_repository_infected_now() {
    let mut repo = history();
    repo.named("refs/heads/main", "c2");
    repo.named("refs/tags/v1.0", "c1");
    let found = investigate(&repo, &[], &stored());
    assert_eq!(found.state, RepositoryState::InfectedNow, "{found:?}");
    assert!(found.refs.iter().any(|state| state.reference == "refs/tags/v1.0" && !state.tip_blobs.is_empty()), "{:?}", found.refs);
}

#[test]
fn an_account_that_hand_edits_an_infected_gitignore_is_not_accused() {
    let mut repo = history();
    repo.commit("g1", &["c0"], &["k", "g"], &[&[("g", ".gitignore")]]);
    repo.named("refs/heads/main", "g1");
    let stored = stored_with(vec![judged("g", Confidence::Confirmed, true)]);
    let found = investigate(&repo, &[push("push", "editor", "2025-01-01T00:01:00Z", Some("c0"), Some("g1"))], &stored);
    assert_eq!(effects(&found), [PushEffect::NewCarrierEditsOnly]);
    assert!(!found.events[0].new_payload && !found.events[0].pushed_a_payload(), "{found:?}");
    assert_eq!(found.state, RepositoryState::TracesAtTip);
    assert!(indicators(&[found], &BTreeMap::new()).iter().all(|indicator| indicator.kind != IndicatorKind::Actor));
}

#[test]
fn the_entry_names_the_earliest_carrying_commit_a_push_brought_and_the_tip_it_pushed_as() {
    let mut repo = history();
    repo.commit("tidy", &["c1"], &["k", "p"], &[&[]]);
    repo.commit("b2", &["tidy"], &["k", "p", "t"], &[&[("t", ".gitignore")]]);
    repo.commit("last", &["b2"], &["k", "p", "t"], &[&[]]);
    repo.named("refs/heads/main", "last");
    let found = investigate(&repo, &[push("push", "a", "2025-01-01T00:01:00Z", Some("c0"), Some("last"))], &stored());
    assert_eq!(found.events[0].first_carrying_commit.as_deref(), Some(id("c1").as_str()));
    let entry = entry(&[found]).expect("an entry");
    assert_eq!((entry.commit, entry.pushed_as), (id("c1"), id("last")));
}

#[test]
fn a_carried_blob_no_ref_reaches_keeps_the_repository_from_reading_clean() {
    let mut repo = history();
    repo.named("refs/heads/main", "c0");
    let found = investigate(&repo, &[], &stored_with(vec![judged("u", Confidence::Confirmed, false)]));
    assert_eq!(found.state, RepositoryState::ResidueOnly, "{found:?}");
    assert_eq!(found.unreachable_blobs, [id("u")]);
}

#[test]
fn a_carrier_edit_before_a_payload_push_never_becomes_the_entry() {
    let mut repo = history();
    repo.commit("g1", &["c0"], &["k", "g"], &[&[("g", ".gitignore")]]);
    repo.commit("g2", &["g1"], &["k", "g", "p"], &[&[("p", "postcss.config.mjs")]]);
    repo.named("refs/heads/main", "g2");
    let stored = stored_with(vec![judged("g", Confidence::Confirmed, true)]);
    let log = [push("push", "editor", "2025-01-01T00:01:00Z", Some("c0"), Some("g1")), push("push", "mallory", "2025-01-01T00:02:00Z", Some("g1"), Some("g2"))];
    let found = investigate(&repo, &log, &stored);
    assert_eq!(effects(&found), [PushEffect::NewCarrierEditsOnly, PushEffect::NewPayload], "case 1");
    let entry = entry(&[found]).expect("an entry");
    assert_eq!((entry.actor.as_deref(), entry.commit.as_str()), (Some("mallory"), id("g2").as_str()), "case 1");
}

#[test]
fn a_push_time_that_cannot_be_read_never_becomes_a_first_seen_time() {
    let mut repo = history();
    repo.named("refs/heads/main", "c1");
    repo.named("refs/heads/copy", "c1");
    let mut copied = push("push", "b", "yesterday", Some("c0"), Some("c1"));
    copied.reference = Some("refs/heads/copy".into());
    let found = investigate(&repo, &[push("push", "a", "2025-01-01T00:05:00Z", Some("c0"), Some("c1")), copied], &stored());
    let listed = indicators(&[found], &BTreeMap::new());
    let commit = listed.iter().find(|indicator| indicator.kind == IndicatorKind::Commit).expect("a commit indicator");
    assert_eq!(commit.first_seen, None, "case 1");
}
