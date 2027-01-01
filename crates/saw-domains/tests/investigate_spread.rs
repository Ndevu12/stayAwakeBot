//! Tests for the investigation rules across repositories: force-push bursts, the entry, the
//! repositories at risk and the indicators.

use std::collections::BTreeMap;

use saw_domains::investigate::analyse::at_risk::at_risk;
use saw_domains::investigate::analyse::indicators::indicators;
use saw_domains::investigate::analyse::spread::{bursts, entry};
use saw_model::documents::investigation::{CarryingCommit, IndicatorKind, PushEffect, PushEvent, RefState, RepositoryInvestigation, RepositoryState, StoredPayload};

fn event(kind: &str, actor: &str, time: &str, effect: PushEffect) -> PushEvent {
    PushEvent {
        time: time.into(),
        kind: kind.into(),
        actor: Some(actor.into()),
        reference: "main".into(),
        before: "b".repeat(40),
        after: "a".repeat(40),
        brought_commits: Vec::new(),
        first_arrival_of: if matches!(effect, PushEffect::NewPayload) { vec!["p".repeat(40)] } else { Vec::new() },
        first_carrying_commit: None,
        new_payload: matches!(effect, PushEffect::NewPayload),
        before_tip_carries: None,
        after_tip_carries: None,
        unknown: None,
        effect,
    }
}

fn repository(name: &str, state: RepositoryState, events: Vec<PushEvent>) -> RepositoryInvestigation {
    RepositoryInvestigation { account: "acct".into(), name: name.into(), state, payload_blobs: Vec::new(), review_blobs: Vec::new(), carrying_commits: Vec::new(), refs: Vec::new(), events, unretrievable: Vec::new(), unreachable_blobs: Vec::new(), unknown_arrivals: Vec::new(), unread_versions: 0, not_checked: None, partly_read: None, push_log_from: None }
}

fn carrying(commit: &str) -> CarryingCommit {
    CarryingCommit { commit: commit.repeat(40), author: "x".into(), author_time: String::new(), committer_time: String::new(), blobs: vec!["p".repeat(40)], forged_merge: false }
}

#[test]
fn three_force_pushes_by_one_account_within_two_minutes_are_a_burst() {
    let force = |actor: &str, time: &str| event("force_push", actor, time, PushEffect::None);
    let one = repository("one", RepositoryState::Clean, vec![force("m", "2025-01-01T00:00:00Z"), force("m", "2025-01-01T00:01:30Z"), force("n", "2025-01-01T00:00:10Z")]);
    let two = repository("two", RepositoryState::Clean, vec![force("m", "2025-01-01T00:02:00Z"), force("m", "2025-01-01T00:05:00Z"), force("n", "2025-01-01T00:00:20Z")]);
    let found = bursts(&[one, two]);
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].actor.as_str(), found[0].start.as_str(), found[0].count), ("m", "2025-01-01T00:00:00Z", 3));
    assert_eq!(found[0].targets, ["acct/one:main", "acct/two:main"]);
}

#[test]
fn the_entry_is_the_earliest_known_push_that_brought_a_payload() {
    let mut unknown = event("push", "early", "2025-01-01T00:00:00Z", PushEffect::NewPayload);
    unknown.unknown = Some("pushed commit not retrievable".into());
    let one = repository("one", RepositoryState::InfectedNow, vec![unknown, event("push", "late", "2025-01-03T00:00:00Z", PushEffect::NewPayload)]);
    let mut carrier_only = event("pr_merge", "editor", "2025-01-01T06:00:00Z", PushEffect::NewContentViaMerge);
    carrier_only.first_arrival_of = vec!["t".repeat(40)];
    let mut merged = event("pr_merge", "zero", "2025-01-02T00:00:00Z", PushEffect::NewContentViaMerge);
    (merged.new_payload, merged.first_arrival_of) = (true, vec!["p".repeat(40)]);
    let two = repository("two", RepositoryState::InfectedNow, vec![carrier_only, event("push", "x", "2025-01-01T12:00:00Z", PushEffect::RePushed), merged]);
    let found = entry(&[one, two]).expect("an entry");
    assert_eq!((found.repository.as_str(), found.actor.as_deref(), found.how), ("two", Some("zero"), PushEffect::NewContentViaMerge));
    assert_eq!(entry(&[repository("three", RepositoryState::Clean, Vec::new())]), None);
}

#[test]
fn each_rule_puts_a_repository_at_risk_with_its_reason() {
    let mut infected = repository("infected", RepositoryState::InfectedNow, vec![event("push", "mallory", "2025-01-01T00:00:00Z", PushEffect::NewPayload)]);
    infected.carrying_commits = vec![carrying("c")];
    let pushed_to = repository("pushed-to", RepositoryState::Clean, vec![event("push", "mallory", "2025-01-02T00:00:00Z", PushEffect::None)]);
    let mut pulled = repository("pulled", RepositoryState::CompromisedHistory, Vec::new());
    pulled.refs = vec![RefState { reference: "refs/pull/3/head".into(), commit: "d".repeat(40), tip_blobs: Vec::new(), history_carries: true }];
    let mut partly_pulled = pulled.clone();
    (partly_pulled.name, partly_pulled.partly_read) = ("partly-pulled".into(), Some("its copy could not be fully read".into()));
    let mut unread_pulled = pulled.clone();
    (unread_pulled.name, unread_pulled.unread_versions) = ("unread-pulled".into(), 1);
    let mut unfetched_pulled = pulled.clone();
    (unfetched_pulled.name, unfetched_pulled.unretrievable) = ("unfetched-pulled".into(), vec!["e".repeat(40)]);
    let workflows = repository("workflows", RepositoryState::Clean, Vec::new());
    let mut sharing = repository("sharing", RepositoryState::ResidueOnly, Vec::new());
    sharing.carrying_commits = vec![carrying("c")];
    let weak = BTreeMap::from([("acct/workflows".to_string(), vec!["refs/heads/main".to_string()])]);
    let found = at_risk(&[infected, pushed_to, pulled, partly_pulled, unread_pulled, unfetched_pulled, workflows, sharing], &weak);
    let reasons: BTreeMap<String, Vec<String>> = found.into_iter().map(|risk| (risk.repository, risk.reasons)).collect();
    assert_eq!(reasons.keys().collect::<Vec<_>>(), ["partly-pulled", "pulled", "pushed-to", "sharing", "unfetched-pulled", "unread-pulled", "workflows"]);
    assert_eq!(reasons["partly-pulled"], ["pull request ref refs/pull/3/head carries a worm's blob"], "case 1");
    assert_eq!(reasons["unread-pulled"], ["pull request ref refs/pull/3/head carries a worm's blob"], "case 2");
    assert_eq!(reasons["unfetched-pulled"], ["pull request ref refs/pull/3/head carries a worm's blob"], "case 3");
    assert_eq!(reasons["pushed-to"], ["mallory pushed to it before, and pushed a new payload to acct/infected"]);
    assert_eq!(reasons["pulled"], ["pull request ref refs/pull/3/head carries a worm's blob while every branch tip is clean"]);
    assert_eq!(reasons["workflows"], ["a workflow on refs/heads/main runs on outsiders' events with the repository's secrets"]);
    assert_eq!(reasons["sharing"], [format!("shares carrying commit {} with acct/infected, which is infected now", "c".repeat(12))]);
}

#[test]
fn indicators_name_blobs_files_commits_actors_and_file_names() {
    let mut infected = repository("infected", RepositoryState::InfectedNow, vec![event("push", "mallory", "2025-01-01T00:00:00Z", PushEffect::NewPayload)]);
    infected.payload_blobs = vec![StoredPayload { blob: "p".repeat(40), signature_ids: vec!["sig".into()], confirmed: true, paths: vec!["src/postcss.config.mjs".into()], bytes: Some(9) }];
    infected.carrying_commits = vec![carrying("c")];
    infected.events[0].brought_commits = vec!["c".repeat(40)];
    let found = indicators(&[infected], &BTreeMap::from([("p".repeat(40), "f".repeat(64))]));
    let kinds: Vec<(IndicatorKind, String)> = found.iter().map(|indicator| (indicator.kind, indicator.value.clone())).collect();
    assert_eq!(
        kinds,
        [
            (IndicatorKind::FileSha256, "f".repeat(64)),
            (IndicatorKind::GitBlob, "p".repeat(40)),
            (IndicatorKind::Commit, "c".repeat(40)),
            (IndicatorKind::Actor, "mallory".into()),
            (IndicatorKind::FileName, "postcss.config.mjs".into()),
        ]
    );
    assert!(found.iter().all(|indicator| indicator.first_seen.as_deref() == Some("2025-01-01T00:00:00Z") && indicator.signature_ids == ["sig"] && indicator.repositories == ["acct/infected"]));
}

#[test]
fn a_burst_counts_what_its_pushes_did_and_a_merge_bringing_a_payload_accuses_no_account() {
    let removals: Vec<PushEvent> = ["2025-01-01T00:00:00Z", "2025-01-01T00:00:30Z", "2025-01-01T00:01:00Z"].iter().map(|time| event("force_push", "cleaner", time, PushEffect::RemovedFromTip)).collect();
    let mut mixed = removals.clone();
    mixed[2] = event("force_push", "cleaner", "2025-01-01T00:01:00Z", PushEffect::NewPayload);
    let found = bursts(&[repository("one", RepositoryState::Clean, removals)]);
    let counts = |found: Vec<saw_model::documents::investigation::ForcePushBurst>| found.iter().map(|burst| (burst.removed, burst.pushed_again, burst.brought_new)).collect::<Vec<_>>();
    assert_eq!(counts(found), [(3, 0, 0)]);
    assert_eq!(counts(bursts(&[repository("one", RepositoryState::Clean, mixed)])), [(2, 0, 1)]);

    let merged = repository("two", RepositoryState::InfectedNow, vec![event("pr_merge", "merger", "2025-01-01T00:00:00Z", PushEffect::NewPayload)]);
    let actors: Vec<String> = indicators(&[merged], &BTreeMap::new()).into_iter().filter(|indicator| indicator.kind == IndicatorKind::Actor).map(|indicator| indicator.value).collect();
    assert!(actors.is_empty(), "{actors:?}");
}
