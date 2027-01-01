//! Tests that the reports never show a repository cleaner than it is or say something false, and
//! hold up against hostile evidence values and an entry already standing where the report goes.

#[path = "../../saw-model/tests/support/investigation_fixture.rs"]
mod investigation_fixture;

use std::fs;

use saw_model::documents::investigation::{Investigation, PushEffect, RefState, RepositoryState, UnlistedAccount, UnknownArrival, UnknownArrivalReason};
use saw_platform::sandbox::Isolated;
use saw_present::investigation_output::{rendered_reports, repository_lines, write_report_folder};

use investigation_fixture::{ENTRY_COMMIT, LOST_COMMIT, OTHER_REF, PAYLOAD_BLOB, PUSHED_TIP, investigation};

fn report(investigation: &Investigation, name: &str) -> String {
    rendered_reports(investigation).unwrap().into_iter().find(|(file, _)| *file == name).unwrap().1
}

fn reference(name: &str, tip_blobs: Vec<String>) -> RefState {
    RefState { reference: name.into(), commit: ENTRY_COMMIT.into(), tip_blobs, history_carries: true }
}

#[test]
fn a_repository_that_could_not_be_checked_says_why_and_how_to_check_it_again() {
    let mut found = investigation();
    found.repositories[3].state = RepositoryState::NotChecked;
    found.repositories[3].not_checked = Some("collection failed: GitHub API error: 502".into());
    let lines = repository_lines(&found);
    assert!(lines.contains(&"dev-beta/notes: could not be checked: collection failed: GitHub API error: 502; run saw investigate --repo dev-beta/notes again.".to_string()), "{lines:?}");
    let incident = report(&found, "incident.md");
    assert!(incident.contains("- `dev-beta/notes`: could not be checked: `collection failed: GitHub API error: 502`; run `saw investigate --repo dev-beta/notes` again."), "{incident}");
    assert!(incident.contains("| `dev-beta/notes` | could not be checked: its evidence is missing or unreadable |"), "{incident}");
    let cleanup = report(&found, "cleanup.md");
    assert!(cleanup.contains("Run `saw investigate --repo dev-beta/notes` again: it could not be checked"), "{cleanup}");
    assert!(!cleanup.contains("Nothing to clean in"), "{cleanup}");
}

#[test]
fn a_tag_and_an_overwritten_commit_get_their_own_steps_and_the_last_step_investigates_again() {
    let mut found = investigation();
    found.repositories[0].refs.push(reference("refs/tags/v1.0", vec![PAYLOAD_BLOB.into()]));
    found.repositories[2].refs.push(reference(&format!("refs/recovered/{LOST_COMMIT}"), Vec::new()));
    let (incident, cleanup) = (report(&found, "incident.md"), report(&found, "cleanup.md"));
    assert!(cleanup.contains("Delete these tags, or replace each with one on a clean commit, and withdraw any release made from them: `v1.0`."), "{cleanup}");
    assert!(incident.contains("`main`, `tags/v1.0`"), "{incident}");
    assert!(incident.contains("- `dev-beta/tools`: overwritten commits GitHub still serves: `dead00112233`."), "{incident}");
    assert!(cleanup.contains("Run `saw investigate --repo example-org/web` again and check that it reads clean."), "{cleanup}");
    for name in ["incident.md", "incident.html", "cleanup.md"] {
        let text = report(&found, name);
        assert!(!text.contains("refs/recovered/") && !text.contains("on a fresh clone"), "{name}");
    }
}

#[test]
fn only_a_push_or_force_push_of_a_payload_accuses_an_account_and_removals_are_named_apart() {
    let mut found = investigation();
    let mut merged = found.repositories[0].events[0].clone();
    (merged.kind, merged.actor) = ("pr_merge".into(), Some("dev-gamma".into()));
    found.repositories[3].events.push(merged);
    let mut removal = found.repositories[1].events[0].clone();
    removal.actor = Some("dev-delta".into());
    found.repositories[1].events.push(removal);
    let (incident, cleanup) = (report(&found, "incident.md"), report(&found, "cleanup.md"));
    assert!(incident.contains("These accounts pushed a payload, so the machines they pushed from are infected: `dev-alpha`."), "{incident}");
    assert!(cleanup.contains("so the machines they pushed from are infected: `dev-alpha`."), "{cleanup}");
    assert!(incident.contains("Accounts whose pushes moved infected content: `dev-alpha`, `dev-beta`, `dev-gamma`."), "{incident}");
    assert!(incident.contains("Accounts whose pushes removed infected content: `dev-beta`, `dev-delta`."), "{incident}");
    assert!(incident.contains("Other bursts of force-pushes:") && incident.contains("force-pushed 3 times in two minutes from `2026-11-12T10:05:00Z`: 1 removed it, 1 pushed existing content again, 0 brought new content, to "), "{incident}");
    assert!(incident.contains("Repositories at risk (of those investigated): 2.") && !incident.contains("Other repositories"), "{incident}");
}

#[test]
fn evidence_values_never_become_markup_or_a_formula_and_lose_their_control_characters() {
    let mut found = investigation();
    found.repositories[0].events[0].kind = "<img src=x onerror=alert(1)>".into();
    found.repositories[0].events[1].actor = Some("=HYPERLINK(\"x\")\u{1b}[31m".into());
    let incident = report(&found, "incident.md");
    assert!(incident.matches("<img").count() == incident.matches("`<img").count() && incident.contains("made a `<img src=x onerror=alert(1)>` push to `main`: brought a new payload |"), "{incident}");
    assert!(!report(&found, "incident.html").contains("<img"));
    let (csv, jsonl) = (report(&found, "timeline.csv"), report(&found, "timeline.jsonl"));
    assert!(csv.contains(",\"'=HYPERLINK(\"\"x\"\")[31m\",") && !csv.contains('\u{1b}'), "{csv}");
    assert!(!jsonl.contains('\u{1b}') && !jsonl.contains("\\u001b") && !jsonl.contains("\\u001B"), "{jsonl}");
    assert!(incident.contains("could not be fetched from GitHub") && !incident.contains("no longer serves"), "{incident}");
    assert!(repository_lines(&found).iter().any(|line| line.starts_with("dev-beta/tools:") && line.ends_with("Part of its history could not be checked.")));
    assert_eq!(found.repositories[1].events[0].effect, PushEffect::RemovedFromTip);
}

/// A text holding a C0 control, DEL, a C1 control and bidi and invisible formatting controls.
const HOSTILE: &str = "x\u{1b}]0;PWNED\u{7}\u{1b}[2J\u{7f}\u{9b}31m\u{202e}\u{2066}\u{200e}y";

/// The characters no report may show.
const HIDDEN: [char; 7] = ['\u{1b}', '\u{7}', '\u{7f}', '\u{9b}', '\u{202e}', '\u{2066}', '\u{200e}'];

#[test]
fn every_report_drops_each_kind_of_hidden_character_from_evidence_values() {
    let mut found = investigation();
    found.repositories[0].payload_blobs[0].paths.push(format!("src/{HOSTILE}.js"));
    found.repositories[0].events[1].actor = Some(HOSTILE.into());
    found.repositories[3].state = RepositoryState::NotChecked;
    found.repositories[3].not_checked = Some(format!("collection failed: {HOSTILE}"));
    found.indicators[6].value = HOSTILE.into();
    for name in ["incident.md", "incident.html", "cleanup.md", "indicators.csv", "timeline.csv", "timeline.jsonl"] {
        let text = report(&found, name);
        assert!(text.contains("PWNED"), "{name} shows the value");
        assert!(!text.contains(HIDDEN) && !text.to_lowercase().contains("\\u001b") && !text.to_lowercase().contains("\\u202e"), "{name}: {text:?}");
    }
    assert!(repository_lines(&found).iter().all(|line| !line.contains(HIDDEN)));
}

#[test]
fn other_refs_and_unreachable_blobs_get_their_steps_each_commit_is_named_once_and_the_entry_shows_its_push() {
    let mut found = investigation();
    found.repositories[0].refs.push(reference(&format!("refs/recovered/{ENTRY_COMMIT}"), Vec::new()));
    let (incident, cleanup) = (report(&found, "incident.md"), report(&found, "cleanup.md"));
    assert!(cleanup.contains(&format!("Delete these refs, which hold it outside every branch and tag: `{OTHER_REF}`.")), "{cleanup}");
    assert!(incident.contains("- `dev-beta/tools`: blobs stored in the repository, reachable from no branch or tag: `0b5c0e0e0011`."), "{incident}");
    assert!(cleanup.contains("stored in the repository and reachable from no branch or tag: `0b5c0e0e0011`."), "{cleanup}");
    for text in [&incident, &cleanup] {
        let purges: Vec<&str> = text.lines().filter(|line| line.contains("cached views") && line.contains(&ENTRY_COMMIT[..12])).collect();
        assert!(!purges.is_empty() && purges.iter().all(|line| line.matches(&ENTRY_COMMIT[..12]).count() == 1), "{purges:?}");
    }
    assert!(incident.contains(&format!("The first bad change is commit `{}`", &ENTRY_COMMIT[..12])) && incident.contains(&format!("Pushed as commit `{}`.", &PUSHED_TIP[..12])), "{incident}");
}

#[cfg(unix)]
#[test]
fn the_report_folder_is_made_new_and_never_through_an_entry_already_there() {
    let isolated = Isolated::new("investigation-report-folder").unwrap();
    let outside = isolated.folder("outside").unwrap();
    let linked = isolated.folder("linked").unwrap();
    std::os::unix::fs::symlink(&outside, linked.join("report")).unwrap();
    let standing = isolated.folder("standing/report").unwrap();
    for output in [linked.clone(), standing.parent().unwrap().to_path_buf()] {
        let refused = write_report_folder(&output, &investigation()).unwrap_err().to_string();
        assert!(refused.ends_with("report is already there: saw writes the report into a new folder"), "{refused}");
    }
    assert_eq!((fs::read_dir(&outside).unwrap().count(), fs::read_dir(&standing).unwrap().count()), (0, 0));
    let written = write_report_folder(&isolated.folder("fresh").unwrap(), &investigation()).unwrap();
    assert!(written.join("incident.md").is_file() && written.join("redacted").join("incident.md").is_file());
}

#[test]
fn the_reports_record_the_evidence_manifest_sha256() {
    let found = investigation();
    let digest = "ab".repeat(32);
    assert!(report(&found, "incident.md").contains(&format!("Evidence manifest SHA-256: `{digest}`.")));
    assert!(report(&found, "investigation.json").contains(&format!("\"evidence_manifest_sha256\": \"{digest}\"")));
}

#[test]
fn the_clean_up_cleans_each_infected_tip_then_history_then_other_refs_and_purges_last() {
    let mut found = investigation();
    found.repositories[0].refs.push(reference("refs/heads/feature", vec![PAYLOAD_BLOB.into()]));
    let cleanup = report(&found, "cleanup.md");
    let web = &cleanup[cleanup.find("example-org/web").unwrap()..];
    let web = &web[..web.find("example-org/api").unwrap()];
    let order = ["check out `main`, run `saw fix`", "check out `feature`, run `saw fix`", "run `saw fix amend` to take it out of the past commits of `main`, `feature`", "Close the pull requests", "Last, once no branch or tag reaches them", "check that it reads clean"];
    let places: Vec<usize> = order.iter().map(|step| web.find(step).unwrap_or_else(|| panic!("{step} missing: {web}"))).collect();
    assert!(places.windows(2).all(|pair| pair[0] < pair[1]), "{web}");
}

#[test]
fn a_partly_read_push_and_arrivals_whose_push_cannot_be_named_are_shown_and_accuse_no_one() {
    let mut found = investigation();
    let entry = found.entry.as_mut().unwrap();
    (entry.unknown, entry.actor) = (Some(UnknownArrivalReason::OutsideTheLog), None);
    let arrival = |reason, place: Option<&str>| UnknownArrival { blob: PAYLOAD_BLOB.into(), reason, by: Some("2026-11-12T10:06:30Z".into()), reference: "dev".into(), commit: PUSHED_TIP.into(), place: place.map(String::from) };
    found.repositories[2].unknown_arrivals.extend([arrival(UnknownArrivalReason::BeforeTheLog, None), arrival(UnknownArrivalReason::OutsideTheLog, Some("refs/pull/1/head"))]);
    found.repositories[0].unknown_arrivals.push(arrival(UnknownArrivalReason::OutsideTheLog, Some("refs/heads/evil")));
    let incident = report(&found, "incident.md");
    assert!(incident.contains("The first bad change cannot be named: the push log does not show where all the infected content came from, so no account is named for it. The earliest time the push log shows infected content is `2026-11-12T10:00:00Z`."), "{incident}");
    assert!(incident.contains("The first arrival of infected content cannot be named, and no account is named for it."), "{incident}");
    assert!(incident.contains("- `example-org/web`: blobs `a1b2c3d4e5f6` sits on `evil`, which the push log never shows receiving it; it was there by `2026-11-12T10:06:30Z`."), "{incident}");
    assert!(incident.contains("- `dev-beta/tools`: blobs `a1b2c3d4e5f6` came through pull request `1`, from outside the push log; it was there by"), "{incident}");
    assert!(incident.contains("- `dev-beta/tools`: blobs `a1b2c3d4e5f6` arrived before GitHub's push log begins (`2026-11-12T10:06:30Z`)."), "{incident}");
    assert!(incident.contains("this push could not be fully read: `overwritten commit not retrievable`"), "{incident}");
    let timeline = report(&found, "timeline.csv");
    assert!(timeline.lines().next().unwrap().ends_with(",partly_read") && timeline.lines().any(|line| line.ends_with(",overwritten commit not retrievable")), "{timeline}");
    let partly_read: Vec<serde_json::Value> = report(&found, "timeline.jsonl").lines().map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap()["partly_read"].clone()).collect();
    assert!(partly_read.contains(&serde_json::Value::from("overwritten commit not retrievable")) && partly_read.contains(&serde_json::Value::Null), "{partly_read:?}");
}

#[test]
fn a_suggested_command_quotes_the_repository_it_names() {
    let mut found = investigation();
    found.repositories[2].name = "tools;$(id)".into();
    found.repositories[2].not_checked = Some("its copy is missing".into());
    let quoted = "saw investigate --repo 'dev-beta/tools;$(id)'";
    for name in ["incident.md", "cleanup.md"] {
        let text = report(&found, name);
        assert!(text.contains(quoted) && !text.contains("--repo dev-beta/tools;"), "{name}: {text}");
    }
    assert!(repository_lines(&found).iter().any(|line| line.contains(quoted)), "{:?}", repository_lines(&found));
}

#[test]
fn an_unread_repository_version_or_commit_or_an_unlisted_account_never_reads_as_no_infected_push() {
    let mut unread = investigation();
    unread.entry = None;
    unread.repositories[0].state = RepositoryState::NotChecked;
    unread.repositories[0].not_checked = Some("its copy could not be opened".into());
    let mut unlisted = investigation();
    unlisted.entry = None;
    unlisted.unlisted_accounts = vec![UnlistedAccount { account: "example-org".into(), reason: "GitHub did not answer".into() }];
    let mut read_in_full = investigation();
    read_in_full.entry = None;
    for repository in &mut read_in_full.repositories {
        (repository.unread_versions, repository.unretrievable) = (0, Vec::new());
    }
    assert!(report(&read_in_full, "incident.md").contains("No push in GitHub's push log brought"), "case 0");
    let (mut unread_version, mut unfetched) = (read_in_full.clone(), read_in_full.clone());
    unread_version.repositories[0].unread_versions = 1;
    unfetched.repositories[0].unretrievable = vec![LOST_COMMIT.into()];
    for (case, shown) in [(1, &unread), (2, &unlisted), (3, &unread_version), (4, &unfetched)] {
        let incident = report(shown, "incident.md");
        assert!(!incident.contains("No push in GitHub's push log brought"), "case {case}");
        assert!(incident.contains("No arrival of infected content could be established from the evidence that could be read."), "case {case}");
    }
    let incident = report(&unlisted, "incident.md");
    assert!(incident.contains("These accounts' repositories could not be listed, so this investigation does not cover them: `example-org`."), "case 2");
    let lines = repository_lines(&unlisted);
    assert_eq!(lines.last().map(String::as_str), Some("example-org: could not be checked: its repositories could not be listed: GitHub did not answer; run saw investigate on it again."), "case 2");
}
