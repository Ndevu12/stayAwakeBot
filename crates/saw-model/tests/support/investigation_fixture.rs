//! Builds one realistic investigation: two accounts, four repositories in different states, a burst,
//! an entry, repositories at risk and an indicator of each kind.

use saw_model::documents::investigation::{
    AtRisk, CarryingCommit, Entry, ForcePushBurst, Indicator, IndicatorKind, Investigation, PushEffect, PushEvent, RefState, RepositoryInvestigation, RepositoryState, StoredPayload,
};

pub const PAYLOAD_BLOB: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678";
pub const ENTRY_COMMIT: &str = "c0ffee00112233445566778899aabbccddeeff00";
pub const FORGED_MERGE: &str = "f00dfeed00112233445566778899aabbccddeeff";
pub const LOST_COMMIT: &str = "dead00112233445566778899aabbccddeeff0011";
pub const PUSHED_TIP: &str = "be5eba1100112233445566778899aabbccddeeff";
pub const UNREACHABLE_BLOB: &str = "0b5c0e0e00112233445566778899aabbccddeeff";
pub const OTHER_REF: &str = "refs/keep/<i>x</i>";
pub const PAYLOAD_PATH: &str = "src/<b>bold</b>.js";
pub const ACTORS: [&str; 2] = ["dev-alpha", "dev-beta"];
pub const AUTHORS: [&str; 2] = ["Dana Example <dana@example.invalid>", "Ravi Example <ravi@example.invalid>"];

fn texts(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| item.to_string()).collect()
}

#[allow(clippy::too_many_arguments)]
fn push(time: &str, kind: &str, actor: &str, reference: &str, brought: &[&str], firsts: &[&str], tips: (Option<bool>, Option<bool>), unknown: Option<&str>, effect: PushEffect) -> PushEvent {
    PushEvent {
        time: time.to_string(),
        kind: kind.to_string(),
        actor: Some(actor.to_string()),
        reference: reference.to_string(),
        before: "0123456789abcdef0123456789abcdef01234567".to_string(),
        after: PUSHED_TIP.to_string(),
        brought_commits: texts(brought),
        first_arrival_of: texts(firsts),
        first_carrying_commit: brought.first().filter(|_| !firsts.is_empty()).map(|commit| commit.to_string()),
        new_payload: effect == PushEffect::NewPayload,
        before_tip_carries: tips.0,
        after_tip_carries: tips.1,
        unknown: unknown.map(str::to_string),
        effect,
    }
}

fn repository(account: &str, name: &str, state: RepositoryState, refs: Vec<RefState>, commits: Vec<CarryingCommit>, events: Vec<PushEvent>) -> RepositoryInvestigation {
    let push_log_from = events.iter().map(|event| event.time.clone()).min();
    let payload_blobs = if commits.is_empty() && refs.is_empty() {
        Vec::new()
    } else {
        vec![StoredPayload { blob: PAYLOAD_BLOB.to_string(), signature_ids: texts(&["known-worm-loader"]), confirmed: true, paths: texts(&[PAYLOAD_PATH, "package.json"]), bytes: Some(4096) }]
    };
    RepositoryInvestigation { account: account.to_string(), name: name.to_string(), state, payload_blobs, review_blobs: Vec::new(), carrying_commits: commits, refs, events, unretrievable: Vec::new(), unreachable_blobs: Vec::new(), unknown_arrivals: Vec::new(), unread_versions: 0, not_checked: None, partly_read: None, push_log_from }
}

fn reference(name: &str, at_tip: bool) -> RefState {
    RefState { reference: name.to_string(), commit: ENTRY_COMMIT.to_string(), tip_blobs: if at_tip { texts(&[PAYLOAD_BLOB]) } else { Vec::new() }, history_carries: true }
}

fn carrying(commit: &str, author: &str, forged_merge: bool) -> CarryingCommit {
    CarryingCommit { commit: commit.to_string(), author: author.to_string(), author_time: "2024-03-01T09:00:00Z".to_string(), committer_time: "2026-11-12T09:59:00Z".to_string(), blobs: texts(&[PAYLOAD_BLOB]), forged_merge }
}

fn indicator(kind: IndicatorKind, value: &str) -> Indicator {
    Indicator { kind, value: value.to_string(), first_seen: Some("2026-11-12T10:00:00Z".to_string()), repositories: texts(&["example-org/web", "dev-beta/tools"]), signature_ids: texts(&["known-worm-loader"]) }
}

/// Give the investigation every report test reads.
pub fn investigation() -> Investigation {
    let web = repository(
        "example-org",
        "web",
        RepositoryState::InfectedNow,
        vec![reference("refs/heads/main", true), reference("refs/pull/7/head", true)],
        vec![carrying(ENTRY_COMMIT, AUTHORS[0], false)],
        vec![
            push("2026-11-12T10:00:00Z", "push", ACTORS[0], "refs/heads/main", &[ENTRY_COMMIT], &[PAYLOAD_BLOB], (Some(false), Some(true)), None, PushEffect::NewPayload),
            push("2026-11-12T10:05:00Z", "force_push", ACTORS[1], "refs/heads/main", &[ENTRY_COMMIT], &[], (Some(true), Some(true)), None, PushEffect::RePushed),
        ],
    );
    let mut api = repository(
        "example-org",
        "api",
        RepositoryState::CompromisedHistory,
        vec![reference("refs/heads/main", false)],
        vec![carrying(FORGED_MERGE, AUTHORS[1], true)],
        vec![push("2026-11-12T10:05:40Z", "force_push", ACTORS[1], "refs/heads/main", &[], &[], (Some(true), Some(false)), None, PushEffect::RemovedFromTip)],
    );
    api.review_blobs = vec![StoredPayload { blob: "e".repeat(40), signature_ids: texts(&["oversized-config-line"]), confirmed: false, paths: texts(&["vite.config.js"]), bytes: Some(9000) }];
    let mut tools = repository(
        "dev-beta",
        "tools",
        RepositoryState::ResidueOnly,
        vec![reference("refs/pull/3/head", true), reference(OTHER_REF, false)],
        Vec::new(),
        vec![push("2026-11-12T10:06:30Z", "force_push", ACTORS[1], "refs/heads/dev", &[], &[], (None, Some(false)), Some("overwritten commit not retrievable"), PushEffect::None)],
    );
    tools.unretrievable = texts(&[LOST_COMMIT]);
    tools.unread_versions = 3;
    tools.unreachable_blobs = texts(&[UNREACHABLE_BLOB]);
    let notes = repository("dev-beta", "notes", RepositoryState::Clean, Vec::new(), Vec::new(), vec![push("2026-11-01T08:00:00Z", "push", ACTORS[1], "refs/heads/main", &[], &[], (Some(false), Some(false)), None, PushEffect::None)]);
    Investigation {
        generated_at: "2026-12-31T09:00:00Z".to_string(),
        saw_version: "1.3.0".to_string(),
        evidence_manifest_sha256: "ab".repeat(32),
        accounts: texts(&["example-org", "dev-beta"]),
        unlisted_accounts: Vec::new(),
        repositories: vec![web, api, tools, notes],
        bursts: vec![ForcePushBurst { actor: ACTORS[1].to_string(), start: "2026-11-12T10:05:00Z".to_string(), count: 3, targets: texts(&["example-org/web:main", "example-org/api:main", "dev-beta/tools:dev"]), removed: 1, pushed_again: 1, brought_new: 0 }],
        entry: Some(Entry { account: "example-org".to_string(), repository: "web".to_string(), time: "2026-11-12T10:00:00Z".to_string(), actor: Some(ACTORS[0].to_string()), reference: "refs/heads/main".to_string(), commit: ENTRY_COMMIT.to_string(), pushed_as: PUSHED_TIP.to_string(), blobs: texts(&[PAYLOAD_BLOB]), how: PushEffect::NewPayload, unknown: None }),
        at_risk: vec![
            AtRisk { account: "dev-beta".to_string(), repository: "notes".to_string(), reasons: texts(&["dev-alpha pushed to it before, and pushed a new payload to example-org/web"]) },
            AtRisk { account: "example-org".to_string(), repository: "api".to_string(), reasons: texts(&["it shares a carrying commit with example-org/web"]) },
        ],
        indicators: vec![
            indicator(IndicatorKind::FileSha256, "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"),
            indicator(IndicatorKind::GitBlob, PAYLOAD_BLOB),
            indicator(IndicatorKind::Commit, ENTRY_COMMIT),
            indicator(IndicatorKind::Actor, ACTORS[0]),
            indicator(IndicatorKind::Url, "https://payload.example.invalid/dev-alpha/stage.sh"),
            indicator(IndicatorKind::Domain, "payload.example.invalid"),
            indicator(IndicatorKind::FileName, "loader, \"v2\".js"),
        ],
    }
}
