//! What `saw guard setup` says of each outcome, the count that closes a run and the pull request it proposes.

use saw_model::fix_report::submit_result::{SubmitKind, SubmitResult};
use saw_model::gate::{SetupAction, SetupPlan, SetupResult, WorkflowChange};
use saw_platform::sandbox::Isolated;
use saw_present::guard_output::{render_setup, setup_board_tag, setup_incomplete, setup_proposal, setup_summary};
use saw_utils::encodings::surrogate_text::SurrogateText;

const COMMIT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn plan(action: SetupAction) -> SetupPlan {
    let path = SurrogateText::from("guard.yml");
    SetupPlan { changes: vec![WorkflowChange::whole(path.clone(), "name: gate\n".into())], pinned_to: Some(COMMIT.into()), scanner_to: Some("0.21.0".into()), ..SetupPlan::of(action, path) }
}

/// A plan that moves the same step in each workflow named, from a saw version it asked for.
fn moving(action: SetupAction, paths: &[&str]) -> SetupPlan {
    let change = |path: &&str| WorkflowChange { pins: vec!["uses: gate".into()], taken_out: vec!["version: '0.20.1'".into()], ..WorkflowChange::whole(SurrogateText::from(*path), String::new()) };
    SetupPlan { changes: paths.iter().map(change).collect(), scanner_from: Some("0.20.1".into()), ..plan(action) }
}

fn submitted(kind: SubmitKind) -> SetupResult {
    SetupResult { submit: Some(SubmitResult { number: Some(7), url: "u".into(), ..SubmitResult::of(kind) }), slug: Some("acme/app".into()), ..SetupResult::planned(plan(SetupAction::Create)) }
}

fn said(result: &SetupResult) -> String {
    render_setup(result, false).with_surrogates_replaced()
}

#[test]
fn each_outcome_is_named_with_its_path_and_pin() {
    let _sandbox = Isolated::new("guard-setup-text").unwrap();
    let dry = SetupResult { dry_run: true, ..SetupResult::planned(plan(SetupAction::Create)) };
    assert_eq!(said(&dry), "— dry run: would install guard.yml  (→ Ndevu12/SAW_GUARD@aaaaaaaaaaaa…)\n\nname: gate\n");
    let hostile = SetupPlan { changes: vec![WorkflowChange::whole("guard.yml".into(), "branches: [a\u{202e}b]\n".into())], ..plan(SetupAction::Create) };
    assert!(said(&SetupResult { dry_run: true, ..SetupResult::planned(hostile) }).ends_with("branches: [a b]\n"));
    let wrote = SetupResult { wrote: true, ..SetupResult::planned(plan(SetupAction::Repin)) };
    assert!(said(&wrote).starts_with("✓ wrote guard.yml  (repin · pinned @aaaaaaaaaaaa…)\n  Review the diff"));
    assert_eq!(said(&SetupResult::planned(plan(SetupAction::UpToDate))), "✓ already up to date — guard.yml pins Ndevu12/SAW_GUARD@aaaaaaaaaaaa… (latest). Nothing to do.");
    assert_eq!(said(&submitted(SubmitKind::PullRequest)), "✓ opened guard PR #7 (u) on acme/app");
    let unsigned = SetupResult { signed: false, ..submitted(SubmitKind::PullRequest) };
    assert!(said(&unsigned).contains("\n  ⚠ the PR commit is UNSIGNED"));
    assert_eq!(said(&SetupResult::failed("no.\n  → sign\u{1b} in")), "⚠  no.\n  → sign  in");
}

#[test]
fn a_move_names_each_workflow_and_the_lines_it_sets_and_takes_out() {
    let _sandbox = Isolated::new("guard-setup-text").unwrap();
    let dry = |action| said(&SetupResult { dry_run: true, ..SetupResult::planned(moving(action, &["a.yml", "b\u{1b}[2J.yml"])) });
    assert_eq!(dry(SetupAction::Repin), "— dry run: would update the pin in a.yml, b [2J.yml  (→ Ndevu12/SAW_GUARD@aaaaaaaaaaaa…, saw 0.20.1 → 0.21.0)\n\n  uses: gate\n  without `version: '0.20.1'`");
    assert_eq!(dry(SetupAction::Revise), "— dry run: would update the inputs in a.yml, b [2J.yml  (→ Ndevu12/SAW_GUARD@aaaaaaaaaaaa…, saw 0.20.1 → 0.21.0)\n\n  without `version: '0.20.1'`");
    let words = setup_proposal(&moving(SetupAction::Repin, &["a.yml", "b.yml"]));
    assert!(words.body.contains("- **File:** `a.yml`\n- **File:** `b.yml`\n"), "{}", words.body);
    assert!(words.body.contains("\n- **saw version:** `0.20.1` → `0.21.0`, the one this SAW Guard release installs\n"), "{}", words.body);
}

#[test]
fn a_run_counts_what_it_did_and_tells_when_something_was_left_undone() {
    let _sandbox = Isolated::new("guard-setup-text").unwrap();
    let (opened, refused, failed) = (submitted(SubmitKind::PullRequest), submitted(SubmitKind::PullRequestNotCreated), SetupResult::failed("no"));
    assert_eq!(setup_board_tag(&opened), ("[done    ]", "opened/written"));
    assert_eq!((setup_incomplete(&opened), setup_incomplete(&refused), setup_incomplete(&failed)), (false, true, true));
    assert_eq!(setup_summary(&[opened, refused, failed], true), "\n3 repositories: 1 PR opened/updated, 1 PR could NOT be opened (see above), 1 errored.");
    assert_eq!(setup_summary(&[SetupResult::planned(plan(SetupAction::AlreadyGuarded))], false), "\n1 repository: 1 already guarded by another mechanism.");
}

#[test]
fn the_proposal_names_the_file_the_pin_and_why_a_gate_is_replaced() {
    let _sandbox = Isolated::new("guard-setup-text").unwrap();
    let repair = setup_proposal(&SetupPlan { detail: Some("reports a finding nowhere".into()), ..plan(SetupAction::Repair) });
    assert_eq!(repair.commit_message, "ci(security): repair the SAW Guard gate\n\nPin Ndevu12/SAW_GUARD@aaaaaaaaaaaa. Opened by `saw guard setup`.");
    assert!(repair.body.contains("- **File:** `guard.yml`\n- **Replaced because** the gate reports a finding nowhere. "), "{}", repair.body);
    assert_eq!(setup_proposal(&plan(SetupAction::Create)).title, "ci(security): install the SAW Guard gate");
}
