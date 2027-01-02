//! Tests that no push is blamed for a payload when the push log's times cannot order the pushes that
//! could have brought it first, or when stored versions beside it went unread.

#[allow(dead_code)]
mod support {
    pub mod investigation_facts;
}

use std::collections::{BTreeMap, BTreeSet};

use saw_domains::investigate::analyse::indicators::indicators;
use saw_domains::investigate::analyse::partial_reading::checked_repository;
use saw_domains::investigate::analyse::push_log::LoggedPush;
use saw_domains::investigate::analyse::repository::Collected;
use saw_domains::investigate::analyse::stored::StoredBlobs;
use saw_engine::scan::{BlobFinding, JudgedBlob, StoredJudgement};
use saw_model::documents::investigation::{IndicatorKind, RepositoryInvestigation, RepositoryState, UnknownArrivalReason};
use saw_model::finding::Confidence;
use support::investigation_facts::{MemoryRepository, id, push};

const LATER: &str = "2025-01-01T00:03:00Z";

const AT: &str = "2025-01-01T00:01:00Z";

/// Judge blob `p` a confirmed payload, with these stored versions left unread.
fn payload_beside(unread: &[&str]) -> StoredBlobs {
    let finding = BlobFinding { signature_id: "sig-p".into(), category: "code-loader".into(), confidence: Confidence::Confirmed, carrier: false };
    let judged = JudgedBlob { blob: id("p"), paths: BTreeSet::from(["p.js".to_string()]), findings: vec![finding] };
    StoredBlobs::of(&StoredJudgement { blobs: vec![judged], unread: unread.iter().map(|path| path.to_string()).collect(), enumerated: true })
}

/// Judge each of these blobs a confirmed payload, with no stored version left unread.
fn payloads(blobs: &[&str]) -> StoredBlobs {
    let judged = |blob: &&str| {
        let finding = BlobFinding { signature_id: "sig-p".into(), category: "code-loader".into(), confidence: Confidence::Confirmed, carrier: false };
        JudgedBlob { blob: id(blob), paths: BTreeSet::from([format!("{blob}.js")]), findings: vec![finding] }
    };
    StoredBlobs::of(&StoredJudgement { blobs: blobs.iter().map(judged).collect(), unread: BTreeSet::new(), enumerated: true })
}

/// A root `c0` and `c1` adding the payload `p` on it, the tip of `main` and of `copy`.
fn infected() -> MemoryRepository {
    let mut repo = MemoryRepository::default();
    repo.commit("c0", &[], &["k"], &[&[("k", "README.md")]]);
    repo.commit("c1", &["c0"], &["k", "p"], &[&[("p", "postcss.config.mjs")]]);
    repo.named("refs/heads/main", "c1");
    repo.named("refs/heads/copy", "c1");
    repo
}

/// A push from `c0` to `c1` on a branch.
fn brought(actor: &str, time: &str, branch: &str) -> LoggedPush {
    let mut pushed = push("push", actor, time, Some("c0"), Some("c1"));
    pushed.reference = Some(format!("refs/heads/{branch}"));
    pushed
}

/// The pushes that first bring the payload to `main`, then to `copy`, with one more push after them.
fn first_brought_then(more: LoggedPush) -> Vec<LoggedPush> {
    vec![brought("mallory", AT, "main"), brought("mallory", "2025-01-01T00:02:00Z", "copy"), more]
}

fn checked(log: &[LoggedPush], stored: &StoredBlobs) -> RepositoryInvestigation {
    checked_missing(log, stored, Vec::new())
}

fn checked_missing(log: &[LoggedPush], stored: &StoredBlobs, unretrievable: Vec<String>) -> RepositoryInvestigation {
    checked_in(&infected(), log, stored, unretrievable)
}

fn checked_in(repo: &MemoryRepository, log: &[LoggedPush], stored: &StoredBlobs, unretrievable: Vec<String>) -> RepositoryInvestigation {
    checked_repository(Collected { account: "acct", name: "app", log, unretrievable }, repo, stored).expect("harm proven").repository
}

fn blames_someone(found: &RepositoryInvestigation) -> bool {
    let actors = indicators(std::slice::from_ref(found), &BTreeMap::new()).into_iter().any(|indicator| indicator.kind == IndicatorKind::Actor);
    actors || found.events.iter().any(|event| event.pushed_a_payload() || !event.first_arrival_of.is_empty())
}

#[test]
fn pushes_the_log_gives_one_time_that_could_each_bring_the_payload_first_accuse_no_one() {
    let (first, second) = (brought("alice", AT, "main"), brought("bob", AT, "copy"));
    for (case, log) in [(1, [second.clone(), first.clone()]), (2, [first.clone(), second.clone()])] {
        let found = checked(&log, &payload_beside(&[]));
        assert!(!blames_someone(&found), "case {case}");
        let reasons: Vec<UnknownArrivalReason> = found.unknown_arrivals.iter().map(|arrival| arrival.reason).collect();
        assert_eq!(reasons, [UnknownArrivalReason::PushesAtTheSameTime], "case {case}");
    }
    let ordered = checked(&[brought("bob", "2025-01-01T00:02:00Z", "copy"), first], &payload_beside(&[]));
    assert!(blames_someone(&ordered) && ordered.unknown_arrivals.is_empty(), "case 3: the earlier push is named");
}

#[test]
fn an_unread_stored_version_beside_a_proven_payload_keeps_the_harm_and_accuses_no_one() {
    let log = [brought("mallory", AT, "main"), brought("mallory", "2025-01-01T00:02:00Z", "copy")];
    assert!(blames_someone(&checked(&log, &payload_beside(&[]))), "case 0: read in full, the push is named");
    let found = checked(&log, &payload_beside(&["lfs/object.bin"]));
    assert_eq!((found.state, found.partly_read.as_deref()), (RepositoryState::InfectedNow, Some("1 stored versions could not be read")), "case 1");
    assert!(!blames_someone(&found), "case 1");
}

#[test]
fn a_ref_no_push_brought_the_payload_to_is_kept_when_the_first_pushes_tie() {
    let mut tagged = infected();
    tagged.named("refs/tags/v1", "c1");
    let found = checked_in(&tagged, &[brought("alice", AT, "main"), brought("bob", AT, "copy")], &payload_beside(&[]), Vec::new());
    let arrivals: Vec<(UnknownArrivalReason, Option<&str>)> = found.unknown_arrivals.iter().map(|arrival| (arrival.reason, arrival.place.as_deref())).collect();
    assert_eq!(arrivals, [(UnknownArrivalReason::OutsideTheLog, Some("refs/tags/v1"))], "case 1");
    assert!(!blames_someone(&found), "case 1");
}

#[test]
fn a_logged_commit_github_no_longer_serves_beside_a_proven_payload_keeps_the_harm_and_accuses_no_one() {
    let log = [brought("mallory", AT, "main"), brought("mallory", "2025-01-01T00:02:00Z", "copy")];
    let found = checked_missing(&log, &payload_beside(&[]), vec!["e".repeat(40)]);
    assert_eq!((found.state, found.partly_read.as_deref()), (RepositoryState::InfectedNow, Some("1 commits the push log names could not be fetched from GitHub")), "case 1");
    assert!(!blames_someone(&found), "case 1");
}

#[test]
fn a_commit_missing_from_the_copy_that_came_after_the_first_push_leaves_that_push_named() {
    let pushed_later = push("push", "bob", LATER, Some("c1"), Some("d"));
    let overwritten_later = push("force_push", "bob", LATER, Some("e"), Some("c1"));
    for (case, more, unretrievable) in [(1, pushed_later, Vec::new()), (2, overwritten_later, vec![id("e")])] {
        let found = checked_missing(&first_brought_then(more), &payload_beside(&[]), unretrievable);
        assert!(found.partly_read.is_some() && found.unknown_arrivals.is_empty() && blames_someone(&found), "case {case}");
    }
}

#[test]
fn a_missing_commit_that_could_have_come_before_the_first_push_accuses_no_one() {
    let mut overwritten_elsewhere = push("force_push", "eve", LATER, Some("e"), Some("c1"));
    overwritten_elsewhere.reference = Some("refs/heads/other".into());
    let pushed = |time: &str| push("push", "eve", time, Some("c0"), Some("d"));
    let cases = [(1, pushed("2025-01-01T00:00:30Z")), (2, pushed(AT)), (3, pushed("not a time")), (4, overwritten_elsewhere)];
    for (case, more) in cases {
        let found = checked(&first_brought_then(more), &payload_beside(&[]));
        let reasons: Vec<UnknownArrivalReason> = found.unknown_arrivals.iter().map(|arrival| arrival.reason).collect();
        assert!(!blames_someone(&found) && reasons.contains(&UnknownArrivalReason::CopyPartlyRead), "case {case}");
    }
}

#[test]
fn a_commit_missing_between_two_first_pushes_names_no_one_only_for_the_later() {
    let mut repo = infected();
    repo.commit("c2", &["c1"], &["k", "p", "y"], &[&[("y", "y.js")]]);
    repo.named("refs/heads/main", "c2");
    repo.named("refs/heads/copy", "c1");
    let mut side = push("push", "bob", "2025-01-01T00:02:30Z", Some("c1"), Some("d"));
    side.reference = Some("refs/heads/side".into());
    let log = [brought("mallory", AT, "main"), brought("mallory", "2025-01-01T00:02:00Z", "copy"), side, push("push", "carol", LATER, Some("c1"), Some("c2"))];
    let found = checked_in(&repo, &log, &payloads(&["p", "y"]), Vec::new());
    let firsts: Vec<(&str, Vec<String>)> = found.events.iter().filter(|event| !event.first_arrival_of.is_empty()).map(|event| (event.time.as_str(), event.first_arrival_of.clone())).collect();
    assert_eq!(firsts, [(AT, vec![id("p")])], "case 1");
    let unknown: Vec<(String, UnknownArrivalReason)> = found.unknown_arrivals.iter().map(|arrival| (arrival.blob.clone(), arrival.reason)).collect();
    assert_eq!(unknown, [(id("y"), UnknownArrivalReason::CopyPartlyRead)], "case 1");
}
