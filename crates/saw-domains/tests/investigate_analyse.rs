//! Tests for analysing a whole evidence folder: two bundled repositories with a payload the engine
//! confirms, and their push logs.

#![cfg(unix)]

#[allow(dead_code)]
mod support {
    pub mod evidence_folders;
}

use std::fs;

use saw_domains::investigate::analyse::{Made, analyse};
use saw_domains::investigate::collect::verify_evidence;
use saw_model::documents::investigation::{IndicatorKind, PushEffect, RepositoryState};
use saw_platform::sandbox::Isolated;
use support::evidence_folders::{collected, committed, git, loader_line, logged, manifested, opened, repository};

const NO_COMMIT: &str = "0000000000000000000000000000000000000000";

#[test]
fn an_evidence_folder_gives_states_carrying_commits_effects_and_the_entry() {
    let isolated = Isolated::new("investigate-analyse").unwrap();
    let evidence = isolated.folder("evidence").unwrap();
    let payload = loader_line();

    let one = repository(&isolated, "one");
    let one_root = committed(&isolated, &one, &[("README.md", Some("one\n"))], "start");
    let one_infected = committed(&isolated, &one, &[("app/run.js", Some(&payload))], "update");
    let one_log = format!("[{}, {}]", logged("push", "mallory", "2025-01-01T00:10:00Z", &one_root, &one_infected), logged("branch_creation", "dev", "2025-01-01T00:00:00Z", NO_COMMIT, &one_root));
    collected(&isolated, &one, &evidence, "acct", "one", &one_log);

    let two = repository(&isolated, "two");
    let two_root = committed(&isolated, &two, &[("README.md", Some("two\n"))], "start");
    let two_infected = committed(&isolated, &two, &[("app/run.js", Some(&payload))], "update");
    let two_cleaned = committed(&isolated, &two, &[("app/run.js", None)], "clean");
    let two_log = format!("[{}, {}]", logged("push", "bob", "2025-01-01T00:20:00Z", &two_infected, &two_cleaned), logged("push", "mallory", "2025-01-01T00:05:00Z", &two_root, &two_infected));
    collected(&isolated, &two, &evidence, "acct", "two", &two_log);

    let (policy, session) = opened(&isolated);
    let found = analyse(&evidence, &session, &policy, Made { generated_at: "2026-12-31T00:00:00Z", saw_version: "test", evidence_manifest_sha256: "" }).unwrap();

    let blob = git(&isolated, &one, &["rev-parse", "HEAD:app/run.js"]);
    assert!(session.scratch().held().iter().all(|(_, purpose)| purpose != "an evidence repository"), "case 1: every opened copy is released");
    assert_eq!(found.accounts, ["acct"]);
    let [first, second] = &found.repositories[..] else { panic!("two repositories: {:?}", found.repositories) };
    assert_eq!((first.name.as_str(), first.state), ("one", RepositoryState::InfectedNow));
    assert_eq!((second.name.as_str(), second.state), ("two", RepositoryState::CompromisedHistory));
    for (repository, commit) in [(first, &one_infected), (second, &two_infected)] {
        assert_eq!(repository.payload_blobs.len(), 1, "{:?}", repository.payload_blobs);
        let stored = &repository.payload_blobs[0];
        assert!(stored.confirmed && stored.blob == blob && stored.paths == ["app/run.js"] && stored.bytes == Some(payload.len() as u64), "{stored:?}");
        assert_eq!(repository.carrying_commits.iter().map(|carrying| &carrying.commit).collect::<Vec<_>>(), [commit]);
        assert!(!repository.carrying_commits[0].forged_merge);
    }
    assert_eq!(first.refs.iter().map(|state| (state.reference.as_str(), state.tip_blobs.clone())).collect::<Vec<_>>(), [("refs/heads/main", vec![blob.clone()])]);
    assert_eq!(second.refs.iter().map(|state| (state.reference.as_str(), state.tip_blobs.is_empty(), state.history_carries)).collect::<Vec<_>>(), [("refs/heads/main", true, true)]);
    let effects = |events: &[saw_model::documents::investigation::PushEvent]| events.iter().map(|event| event.effect).collect::<Vec<_>>();
    assert_eq!(effects(&first.events), [PushEffect::None, PushEffect::NewPayload]);
    assert_eq!(effects(&second.events), [PushEffect::NewPayload, PushEffect::RemovedFromTip]);
    assert_eq!(first.push_log_from.as_deref(), Some("2025-01-01T00:00:00Z"));

    let entry = found.entry.expect("an entry");
    assert_eq!((entry.repository.as_str(), entry.actor.as_deref(), entry.commit.as_str(), entry.how), ("two", Some("mallory"), two_infected.as_str(), PushEffect::NewPayload));
    assert_eq!(entry.blobs, [blob.clone()]);
    assert!(found.bursts.is_empty());
    let blob_indicator = found.indicators.iter().find(|indicator| indicator.kind == IndicatorKind::GitBlob).expect("a blob indicator");
    assert_eq!((blob_indicator.value.as_str(), blob_indicator.repositories.clone()), (blob.as_str(), vec!["acct/one".to_string(), "acct/two".to_string()]));
    assert_eq!(blob_indicator.first_seen.as_deref(), Some("2025-01-01T00:05:00Z"));
}

#[test]
fn a_packaged_workflow_weakness_alone_leaves_a_repository_clean_and_a_heuristic_finding_asks_for_review() {
    let isolated = Isolated::new("investigate-analyse-weakness").unwrap();
    let evidence = isolated.folder("evidence").unwrap();
    let unpinned = "on: push\npermissions: {}\njobs:\n  call:\n    uses: owner/repo/.github/workflows/build.yml@main\n";
    let outsiders = "on: pull_request_target\njobs:\n  greet:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"${{ github.event.pull_request.title }}\"\n";
    for (name, workflow) in [("weak", unpinned), ("risky", outsiders)] {
        let repo = repository(&isolated, name);
        let root = committed(&isolated, &repo, &[("README.md", Some("start\n"))], "start");
        let head = committed(&isolated, &repo, &[(".github/workflows/build.yml", Some(workflow))], "ci");
        collected(&isolated, &repo, &evidence, "acct", name, &format!("[{}]", logged("push", "dev", "2025-01-01T00:00:00Z", &root, &head)));
    }

    let (policy, session) = opened(&isolated);
    let found = analyse(&evidence, &session, &policy, Made { generated_at: "2026-12-31T00:00:00Z", saw_version: "test", evidence_manifest_sha256: "" }).unwrap();

    let named = |name: &str| found.repositories.iter().find(|repository| repository.name == name).expect("the repository is investigated");
    let weak = named("weak");
    assert_eq!((weak.state, weak.review_blobs.len(), weak.payload_blobs.len()), (RepositoryState::Clean, 0, 0), "{weak:?}");
    let risky = named("risky");
    assert_eq!(risky.state, RepositoryState::Review, "{risky:?}");
    assert!(risky.review_blobs.iter().any(|blob| blob.signature_ids.iter().any(|id| id == "workflow-injection-run")), "{risky:?}");
}

#[test]
fn a_repository_whose_collection_failed_or_whose_evidence_is_missing_could_not_be_checked_and_is_never_clean() {
    let isolated = Isolated::new("investigate-analyse-not-checked").unwrap();
    let evidence = isolated.folder("evidence").unwrap();
    for name in ["failed", "no-log", "no-copy", "tagged"] {
        let repo = repository(&isolated, name);
        let root = committed(&isolated, &repo, &[("README.md", Some("start\n"))], "start");
        if name == "tagged" {
            let infected = committed(&isolated, &repo, &[("app/run.js", Some(&loader_line()))], "update");
            git(&isolated, &repo, &["-c", "user.name=Ada", "-c", "user.email=ada@example.test", "tag", "-a", "v1.0", "-m", "release", &infected]);
            committed(&isolated, &repo, &[("app/run.js", None)], "clean");
        }
        collected(&isolated, &repo, &evidence, "acct", name, &format!("[{}]", logged("push", "dev", "2025-01-01T00:00:00Z", NO_COMMIT, &root)));
    }
    let folder = evidence.join("acct");
    fs::remove_file(folder.join("failed.bundle")).unwrap();
    fs::write(folder.join("failed.collect.json"), r#"{"recovered": [], "unretrievable": [], "failure": "the repository could not be cloned"}"#).unwrap();
    fs::remove_file(folder.join("no-log.pushlog.json")).unwrap();
    fs::remove_file(folder.join("no-copy.bundle")).unwrap();

    let (policy, session) = opened(&isolated);
    let found = analyse(&evidence, &session, &policy, Made { generated_at: "2026-12-31T00:00:00Z", saw_version: "test", evidence_manifest_sha256: "" }).unwrap();

    let named = |name: &str| found.repositories.iter().find(|repository| repository.name == name).expect("the repository is listed");
    for (name, reason) in [("failed", "collection failed: the repository could not be cloned"), ("no-log", "its push log is missing or unreadable"), ("no-copy", "its copy is missing")] {
        assert_eq!((named(name).state, named(name).not_checked.as_deref()), (RepositoryState::NotChecked, Some(reason)), "{name}");
    }
    let tagged = named("tagged");
    assert_eq!(tagged.state, RepositoryState::InfectedNow, "{tagged:?}");
    assert!(tagged.refs.iter().any(|state| state.reference == "refs/tags/v1.0" && !state.tip_blobs.is_empty()), "{:?}", tagged.refs);
}

#[test]
fn a_payload_under_any_other_ref_is_residue_and_an_infected_gitignore_edit_accuses_no_account() {
    let isolated = Isolated::new("investigate-analyse-other-refs").unwrap();
    let evidence = isolated.folder("evidence").unwrap();
    let kept = repository(&isolated, "kept");
    let kept_root = committed(&isolated, &kept, &[("README.md", Some("start\n"))], "start");
    committed(&isolated, &kept, &[("app/run.js", Some(&loader_line()))], "update");
    git(&isolated, &kept, &["update-ref", "refs/keep/x", "HEAD"]);
    git(&isolated, &kept, &["reset", "-q", "--hard", &kept_root]);
    collected(&isolated, &kept, &evidence, "acct", "kept", &format!("[{}]", logged("push", "dev", "2025-01-01T00:00:00Z", NO_COMMIT, &kept_root)));
    let ignored = repository(&isolated, "ignored");
    let ignored_root = committed(&isolated, &ignored, &[("README.md", Some("start\n"))], "start");
    let edited = committed(&isolated, &ignored, &[(".gitignore", Some("node_modules/\ntemp_auto_push.bat\n"))], "ignore");
    collected(&isolated, &ignored, &evidence, "acct", "ignored", &format!("[{}]", logged("push", "editor", "2025-01-01T00:00:00Z", &ignored_root, &edited)));

    let (policy, session) = opened(&isolated);
    let found = analyse(&evidence, &session, &policy, Made { generated_at: "2026-12-31T00:00:00Z", saw_version: "test", evidence_manifest_sha256: "" }).unwrap();

    let named = |name: &str| found.repositories.iter().find(|repository| repository.name == name).expect("the repository is investigated");
    let kept = named("kept");
    assert_eq!(kept.state, RepositoryState::ResidueOnly, "{kept:?}");
    assert!(kept.refs.iter().any(|state| state.reference == "refs/keep/x" && !state.tip_blobs.is_empty()), "{:?}", kept.refs);
    let ignored = named("ignored");
    assert_eq!((ignored.state, ignored.events[0].effect), (RepositoryState::TracesAtTip, PushEffect::NewCarrierEditsOnly), "{ignored:?}");
    assert!(found.payload_pushers().is_empty() && found.indicators.iter().all(|indicator| indicator.kind != IndicatorKind::Actor), "{:?}", found.indicators);
}

#[test]
fn a_repository_reads_clean_only_after_a_complete_reading() {
    let isolated = Isolated::new("investigate-analyse-complete").unwrap();
    let evidence = isolated.folder("evidence").unwrap();
    let folder = evidence.join("acct");
    let mut roots = Vec::new();
    for name in ["headed", "twice", "short", "empty", "blob-tag"] {
        let repo = repository(&isolated, name);
        let root = committed(&isolated, &repo, &[("README.md", Some("start\n"))], "start");
        if name == "headed" || name == "blob-tag" {
            committed(&isolated, &repo, &[("app/run.js", Some(&loader_line()))], "update");
            git(&isolated, &repo, &["checkout", "-q", "--detach"]);
            git(&isolated, &repo, &["update-ref", "refs/heads/main", &root]);
        }
        if name == "twice" {
            committed(&isolated, &repo, &[("docs.md", Some("more\n"))], "more");
        }
        if name == "blob-tag" {
            git(&isolated, &repo, &["tag", "raw", "HEAD:app/run.js"]);
            git(&isolated, &repo, &["checkout", "-q", "main"]);
        }
        collected(&isolated, &repo, &evidence, "acct", name, &format!("[{}]", logged("push", "dev", "2025-01-01T00:00:00Z", NO_COMMIT, &root)));
        roots.push(root);
    }
    let bundle = folder.join("twice.bundle");
    let bytes = fs::read(&bundle).unwrap();
    let first_line = bytes.iter().position(|byte| *byte == b'\n').unwrap() + 1;
    let forged = [&bytes[..first_line], format!("{} refs/heads/main\n", roots[1]).as_bytes(), &bytes[first_line..]].concat();
    fs::write(&bundle, forged).unwrap();
    fs::write(folder.join("short.collect.json"), format!(r#"{{"unretrievable": ["{}"]}}"#, "ab".repeat(20))).unwrap();
    fs::remove_file(folder.join("empty.bundle")).unwrap();
    fs::write(folder.join("empty.collect.json"), r#"{"empty_repository": true}"#).unwrap();

    let (policy, session) = opened(&isolated);
    let found = analyse(&evidence, &session, &policy, Made { generated_at: "2026-12-31T00:00:00Z", saw_version: "test", evidence_manifest_sha256: "" }).unwrap();

    let named = |name: &str| found.repositories.iter().find(|repository| repository.name == name).expect("the repository is listed");
    let headed = named("headed");
    assert_eq!(headed.state, RepositoryState::ResidueOnly, "{headed:?}");
    assert!(headed.refs.iter().any(|state| state.reference == "refs/saw-outside/HEAD" && !state.tip_blobs.is_empty()), "{:?}", headed.refs);
    let blob_tag = named("blob-tag");
    let said = blob_tag.partly_read.clone().unwrap_or_default();
    assert_eq!(blob_tag.state, RepositoryState::ResidueOnly, "{blob_tag:?}");
    assert!(said.contains("git stopped and said: ") && !said.contains("stderr") && !said.contains("[1"), "{blob_tag:?}");
    for (name, reason) in [("twice", "twice, at different commits"), ("short", "1 commits the push log names could not be fetched"), ("empty", "holding no commits, yet its push log holds pushes")] {
        let repository = named(name);
        assert_eq!(repository.state, RepositoryState::NotChecked, "{repository:?}");
        assert!(repository.not_checked.as_deref().is_some_and(|said| said.contains(reason)), "{name}: {:?}", repository.not_checked);
    }
}

#[test]
fn evidence_naming_a_repository_or_account_outside_githubs_grammar_is_refused() {
    let isolated = Isolated::new("investigate-analyse-grammar").unwrap();
    for (case, (account, file, refused)) in [("acct", "web;$(id).pushlog.json", "acct/web;$(id).pushlog.json"), ("bad_acct", "web.pushlog.json", "bad_acct")].into_iter().enumerate() {
        let evidence = isolated.folder(&format!("evidence-{account}")).unwrap();
        fs::create_dir_all(evidence.join(account)).unwrap();
        fs::write(evidence.join(account).join(file), "[]").unwrap();
        manifested(&evidence, &[account]);
        let refusal = verify_evidence(&evidence).expect_err("refused");
        assert!(refusal.file == refused, "case {case}: another file was refused");
        assert!(refusal.reason.contains("is not") && refusal.reason.contains("name GitHub allows"), "case {case}: another reason was given");
    }
}

#[test]
fn an_evidence_entry_that_cannot_be_read_stops_the_analysis() {
    let isolated = Isolated::new("investigate-analyse-unreadable-entry").unwrap();
    let evidence = isolated.folder("evidence").unwrap();
    std::os::unix::fs::symlink(evidence.join("gone"), evidence.join("acct")).unwrap();
    let (policy, session) = opened(&isolated);
    let found = analyse(&evidence, &session, &policy, Made { generated_at: "2026-12-31T00:00:00Z", saw_version: "test", evidence_manifest_sha256: "" });
    assert!(found.is_err(), "case 1");
}
