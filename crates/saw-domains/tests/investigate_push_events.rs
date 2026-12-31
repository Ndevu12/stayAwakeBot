//! Tests for the investigation rules over git facts held in memory: carrying commits, ref and
//! repository states, and each push's effect.

#[allow(dead_code)]
mod support {
    pub mod investigation_facts;
}

use std::collections::BTreeSet;

use saw_domains::investigate::analyse::events::{OVERWRITTEN_UNKNOWN, PUSHED_UNKNOWN};
use saw_domains::investigate::analyse::push_log::LoggedPush;
use saw_domains::investigate::analyse::repository::{Collected, investigated};
use saw_domains::investigate::analyse::stored::StoredBlobs;
use saw_engine::scan::{BlobFinding, JudgedBlob, StoredJudgement};
use saw_model::documents::investigation::{PushEffect, RepositoryInvestigation, RepositoryState};
use saw_model::finding::Confidence;
use support::investigation_facts::{MemoryRepository, id, push};

/// Judge blob `p` a confirmed payload, `t` a worm's trace and `r` a blob to review.
fn stored() -> StoredBlobs {
    let judged = |name: &str, confidence: Confidence| JudgedBlob {
        blob: id(name),
        paths: BTreeSet::from([format!("{name}.js")]),
        findings: vec![BlobFinding { signature_id: format!("sig-{name}"), category: "code-loader".into(), confidence, weakness: false }],
    };
    let mut stored = StoredBlobs::default();
    stored.carried.insert(id("p"), judged("p", Confidence::Confirmed));
    stored.carried.insert(id("t"), judged("t", Confidence::Residue));
    stored.confirmed.insert(id("p"));
    stored.review.insert(id("r"), judged("r", Confidence::Heuristic));
    stored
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
fn an_unknown_push_is_never_the_first_arrival() {
    let repo = history();
    let log = [
        push("force_push", "a", "2025-01-01T00:01:00Z", Some("gone"), Some("c1")),
        push("push", "b", "2025-01-01T00:02:00Z", Some("c1"), Some("lost")),
        push("push", "c", "2025-01-01T00:03:00Z", Some("c0"), Some("c1b")),
    ];
    let found = investigate(&repo, &log, &stored());
    assert_eq!(found.events[0].unknown.as_deref(), Some(OVERWRITTEN_UNKNOWN));
    assert_eq!(found.events[1].unknown.as_deref(), Some(PUSHED_UNKNOWN));
    assert_eq!(effects(&found), [PushEffect::RePushed, PushEffect::None, PushEffect::NewPayload]);
    assert_eq!(found.events[2].first_arrival_of, [id("p")]);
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
    assert_eq!(found.review_blobs.iter().map(|blob| (blob.blob.clone(), blob.confirmed, blob.bytes)).collect::<Vec<_>>(), [(id("r"), false, 10)]);
    assert_eq!(found.events[0].before_tip_carries, None);
    assert_eq!(investigate(&repo, &[], &StoredBlobs::default()).state, RepositoryState::Clean);
}

#[test]
fn a_weakness_alone_leaves_a_repository_clean_and_unread_versions_are_counted() {
    let weak = |name: &str, signature: &str, category: &str| JudgedBlob {
        blob: id(name),
        paths: BTreeSet::from([format!("{name}.yml")]),
        findings: vec![BlobFinding { signature_id: signature.into(), category: category.into(), confidence: Confidence::Heuristic, weakness: true }],
    };
    let judgement = StoredJudgement {
        blobs: vec![weak("w", "workflow-unpinned-action", "workflow-autorun"), weak("s", "config-credential-default", "committed-secret")],
        unread: BTreeSet::from(["app/big.bin".to_string()]),
        enumerated: true,
    };
    let stored = StoredBlobs::of(&judgement);
    assert!(stored.carried.is_empty() && stored.review.is_empty(), "{stored:?}");
    let mut repo = history();
    repo.named("refs/heads/main", "c0");
    let found = investigate(&repo, &[], &stored);
    assert_eq!((found.state, found.review_blobs.len(), found.unread_versions), (RepositoryState::Clean, 0, 1));
    assert_eq!(StoredBlobs::of(&StoredJudgement { enumerated: false, ..StoredJudgement::default() }).unread_versions, 1);
}
