//! The change a gate needs is planned from the workflows a repository holds: every SAW Guard step moves to
//! the release resolved, and nothing else in its workflow does.

use std::collections::BTreeMap;

use saw_domains::gate::{GateWanted, ReleasePin, plan_refusal, plan_setup};
use saw_model::gate::{SetupAction, SetupPlan};
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::yaml;

const COMMIT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const EARLIER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const GATE_FILE: &str = ".github/workflows/saw-guard.yml";
const CI: &str = ".github/workflows/ci.yml";

fn planned_on(workflows: &[(&str, &str)], branches: &[&str]) -> SetupPlan {
    let workflows: BTreeMap<SurrogateText, String> = workflows.iter().map(|(path, text)| (SurrogateText::from(*path), text.to_string())).collect();
    let pin = ReleasePin { commit: COMMIT.into(), tag: Some("v1.4.0".into()), scanner: "0.21.0".into() };
    let push_branches: Vec<String> = branches.iter().map(|branch| branch.to_string()).collect();
    plan_setup(&workflows, &|_| Ok(None), GateWanted { pin: &pin, push_branches: &push_branches }).unwrap()
}

/// Give each workflow a plan writes, with its new text.
fn written(plan: &SetupPlan) -> Vec<(String, String)> {
    plan.changes.iter().map(|change| (change.path.with_surrogates_replaced(), change.content.clone())).collect()
}

/// A workflow whose scanning job runs the steps given, each at the indentation of a step.
fn workflow(steps: &str) -> String {
    format!("on: pull_request\njobs:\n  scan:\n    permissions:\n      contents: read\n    steps:\n{steps}# kept\n")
}

fn gate(pinned: &str, inputs: &str) -> String {
    workflow(&format!("      - uses: Ndevu12/SAW_GUARD@{pinned}\n        with:\n{inputs}"))
}

const REPORTS: &str = "          upload-artifact: true\n";

#[test]
fn a_repository_with_no_gate_gets_one_that_plans_nothing_the_next_time() {
    let _sandbox = Isolated::new("gate-plan").unwrap();
    let plan = planned_on(&[], &["develop", "main"]);
    let [(path, text)] = &written(&plan)[..] else { panic!("{plan:?}") };
    assert_eq!((plan.action, path.as_str()), (SetupAction::Create, GATE_FILE));
    assert!(text.contains("branches: [develop, main]") && text.matches(COMMIT).count() == 3 && !text.contains('<'), "{text}");
    assert!(!text.contains("version: '0") && !text.contains("pr-comment"), "{text}");
    assert!(yaml::load(text).is_ok());
    assert_eq!(planned_on(&[(GATE_FILE, text)], &["main"]).action, SetupAction::UpToDate);
}

#[test]
fn a_gate_written_for_an_earlier_release_moves_whole() {
    let _sandbox = Isolated::new("gate-plan").unwrap();
    let text = written(&planned_on(&[], &["main"])).remove(0).1;
    let earlier = text.replace(COMMIT, EARLIER);
    let moved = planned_on(&[(GATE_FILE, &earlier)], &["main"]);
    assert_eq!((moved.action, written(&moved)), (SetupAction::Repin, vec![(GATE_FILE.into(), text.replace(&format!("SAW_GUARD@{COMMIT}"), &format!("SAW_GUARD@{COMMIT}  # v1.4.0")))]));
    let lock_left_behind = text.replace(&format!("SAW_GUARD_COMMIT: {COMMIT}"), &format!("SAW_GUARD_COMMIT: {EARLIER}"));
    assert!(planned_on(&[(GATE_FILE, &lock_left_behind)], &["main"]).changes[0].content.contains(&format!("SAW_GUARD_COMMIT: {COMMIT}")));
}

#[test]
fn a_step_moves_and_loses_only_the_inputs_the_release_decides() {
    let _sandbox = Isolated::new("gate-plan").unwrap();
    let other_action = "      - uses: pnpm/action-setup@v4\n        with:\n          version: '9'\n";
    let step = |before: &str, pinned: &str, after: &str| workflow(&format!("{other_action}{before}Ndevu12/SAW_GUARD@{pinned}\n{after}{other_action}"));
    let cases = [
        ("      - uses: ", "        with:\n          version: '0.20.1'\n          upload-artifact: true\n", "        with:\n          upload-artifact: true\n"),
        ("      - uses: ", "        with:\n          upload-artifact: true\n          version: 0.20.1  # by hand\n          pr-comment: true\n", "        with:\n          upload-artifact: true\n"),
        ("      - id: scan\n        uses: ", "        with:\n\n          # which saw\n          \"version\": \"0.20.1\"\n          upload-artifact: true\n", "        with:\n\n          # which saw\n          upload-artifact: true\n"),
        ("      - name: Scan\n        with:\n          Version: >-\n            0.20.1\n          upload-artifact: true\n        uses: ", "        if: always()\n", "        if: always()\n"),
        ("      - uses: ", "        with:\n          version: '0.20.1'\n        env:\n          version: '3'\n", "        env:\n          version: '3'\n"),
        ("      - uses: ", "", ""),
    ];
    for (before, inputs, left) in cases {
        let plan = planned_on(&[(CI, &step(before, EARLIER, inputs))], &["main"]);
        let kept = before.replace("          Version: >-\n            0.20.1\n", "");
        assert_eq!((plan.action, written(&plan)), (SetupAction::Repin, vec![(CI.into(), step(&kept, &format!("{COMMIT}  # v1.4.0"), left))]), "{inputs}");
        let done = &plan.changes[0].content;
        assert_eq!(planned_on(&[(CI, done)], &["main"]).action, SetupAction::UpToDate, "{done}");
    }
}

#[test]
fn a_step_already_on_the_release_only_loses_those_inputs() {
    let _sandbox = Isolated::new("gate-plan").unwrap();
    let plan = planned_on(&[(CI, &gate(COMMIT, &format!("          version: '0.20.1'\n{REPORTS}")))], &["main"]);
    assert_eq!((plan.action, plan.scanner_from.as_deref(), plan.scanner_to.as_deref()), (SetupAction::Revise, Some("0.20.1"), Some("0.21.0")));
    assert_eq!((written(&plan), &plan.changes[0].taken_out), (vec![(CI.into(), gate(&format!("{COMMIT}  # v1.4.0"), REPORTS))], &vec!["version: '0.20.1'".to_string()]));
    assert_eq!(planned_on(&[(CI, &gate(&COMMIT.to_uppercase(), REPORTS))], &["main"]).action, SetupAction::UpToDate);
}

#[test]
fn the_steps_of_every_workflow_move_together() {
    let _sandbox = Isolated::new("gate-plan").unwrap();
    let weekly = |pinned: &str| gate(pinned, REPORTS).replace("on: pull_request", "on: schedule");
    let (current, stale) = (gate(COMMIT, REPORTS), weekly("v1"));
    let moved = weekly(&format!("{COMMIT}  # v1.4.0"));
    let plan = planned_on(&[(CI, &current), (".github/workflows/a.yml", &stale), (".github/workflows/z.yml", &stale), (".github/workflows/none.yml", "on: push\njobs: {}\n")], &["main"]);
    assert_eq!((plan.action, written(&plan)), (SetupAction::Repin, vec![(".github/workflows/a.yml".into(), moved.clone()), (".github/workflows/z.yml".into(), moved)]));
}

#[test]
fn a_step_that_cannot_be_moved_exactly_changes_nothing_and_is_named() {
    let _sandbox = Isolated::new("gate-plan").unwrap();
    let in_flow = |pinned: &str| workflow(&format!("      - {{uses: Ndevu12/SAW_GUARD@{pinned}, with: {{upload-artifact: true}}}}\n"));
    for held in [
        in_flow(EARLIER),
        workflow(&format!("      - uses: Ndevu12/SAW_GUARD@{EARLIER}\n        with: {{version: '0.20.1', upload-artifact: true}}\n")),
        workflow(&format!("      - uses: >-\n          Ndevu12/SAW_GUARD@{EARLIER}\n        with:\n{REPORTS}")),
        workflow(&format!("      - {{\n          uses: Ndevu12/SAW_GUARD@{EARLIER}, if: always()\n        }}\n")),
        workflow(&format!("      - {{\n          uses: Ndevu12/SAW_GUARD@{EARLIER} }}\n")),
        workflow(&format!("      - uses: Ndevu12/SAW_GUARD@{EARLIER}\n        with:\n{REPORTS}      - run: |\n          uses: Ndevu12/SAW_GUARD@{EARLIER}\n")),
    ] {
        let plan = planned_on(&[(CI, &gate(EARLIER, REPORTS)), (".github/workflows/z.yml", &held)], &["main"]);
        assert!(plan.changes.is_empty(), "{held}");
        let refusal = plan_refusal(&plan).unwrap().with_surrogates_replaced();
        assert_eq!(refusal, format!("found a SAW Guard gate in .github/workflows/z.yml but couldn't surgically rewrite its pin — set `uses: Ndevu12/SAW_GUARD@{COMMIT}` there manually, and take out `version` and `pr-comment`"));
    }
    assert_eq!(planned_on(&[(CI, &in_flow(COMMIT))], &["main"]).action, SetupAction::UpToDate);
}

#[test]
fn a_gate_that_reports_nowhere_is_rewritten_only_in_its_own_file() {
    let _sandbox = Isolated::new("gate-plan").unwrap();
    let silent = gate(COMMIT, "          comment: true\n");
    let repaired = planned_on(&[(GATE_FILE, &silent), (CI, &gate(EARLIER, REPORTS).replace("on: pull_request", "on: schedule"))], &["main"]);
    assert_eq!((repaired.action, repaired.detail.as_deref()), (SetupAction::Repair, Some("passes comment, which the action never receives; reports a finding nowhere")));
    assert_eq!(written(&repaired).iter().map(|(path, _)| path.as_str()).collect::<Vec<_>>(), [GATE_FILE, CI]);
    let named = silent.replace("  scan:\n", "  scan:\n    name: Worm scan\n");
    assert_eq!(planned_on(&[(GATE_FILE, &named)], &["main"]).action, SetupAction::Repair);
    let reporting_only = silent.replace("comment: true", "fail-on: never");
    assert_eq!(planned_on(&[(GATE_FILE, &reporting_only)], &["main"]).changes, []);
    let elsewhere = planned_on(&[(CI, &silent)], &["main"]);
    assert_eq!((elsewhere.action, elsewhere.detail.is_some()), (SetupAction::UpToDate, true));
}

#[test]
fn a_silent_gate_that_holds_more_than_a_gate_moves_and_keeps_everything_else() {
    let _sandbox = Isolated::new("gate-plan").unwrap();
    let whole = written(&planned_on(&[], &["main"])).remove(0).1;
    let silent = whole.replace(COMMIT, EARLIER).replace("          upload-sarif: true\n          upload-artifact: true\n", "").replace("pull-requests: write", "pull-requests: read");
    assert_eq!(planned_on(&[(GATE_FILE, &silent)], &["main"]).action, SetupAction::Repair, "{silent}");
    let kept_as_it_is = ". This file has settings of your own and was kept. To have a new gate written, move it away and run this again";
    let first_step = format!("        uses: Ndevu12/SAW_GUARD@{EARLIER}\n        with:\n");
    let own = [
        ("jobs:\n", "jobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make lint\n"),
        ("on:\n", "on:\n  merge_group:\n"),
        ("branches: [main]", "branches: [main, stable]"),
        ("jobs:\n", "concurrency: gate\njobs:\n"),
        ("jobs:\n", "env:\n  CI: 1\njobs:\n"),
        ("    runs-on: ubuntu-latest\n", "    runs-on: [self-hosted]\n"),
        ("    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    timeout-minutes: 5\n"),
        (first_step.as_str(), &format!("{first_step}          config-file: .github/saw.yml\n")),
        (first_step.as_str(), &format!("{first_step}          fail-on: suspicious\n")),
        (first_step.as_str(), &format!("{first_step}          require-db: true\n")),
        (first_step.as_str(), &format!("{first_step}          upload-artifact: 'false'\n")),
        ("          fail-on: never\n", "          fail-on: infected\n"),
        ("          github-token: ${{ github.token }}\n", "          github-token: ${{ secrets.ORG_TOKEN }}\n"),
        ("          fetch-depth: 0\n", "          fetch-depth: 0\n          submodules: true\n"),
        ("      - id: scan\n", "      - id: scan\n        env:\n          HTTPS_PROXY: http://proxy.example\n"),
        ("  pull_request:\n", "  pull_request:\n    branches: [stable]\n"),
        ("cron: '0 7 * * 1'", "cron: '0 7 * * *'"),
        ("on:\n", "'on':\n  merge_group:\non:\n"),
        ("  saw-guard:\n    if: github.event_name != 'schedule'\n", "  saw-guard:\n    if: github.event_name == 'push'\n"),
        (first_step.as_str(), &format!("{first_step}          fail-on: never\n")),
        ("      security-events: write\n", "      security-events: write\n      id-token: write\n"),
        ("run: '\"$RUNNER_TEMP/saw/bin/saw\" guard drift'", "run: make deploy"),
    ];
    for (at, added) in own {
        assert!(silent.contains(at), "{at}");
        let held = silent.replacen(at, added, 1);
        let plan = planned_on(&[(GATE_FILE, &held)], &["main"]);
        assert!(plan.action == SetupAction::Repin && plan.detail.as_ref().is_some_and(|said| said.ends_with(kept_as_it_is)), "{added}: {plan:?}");
        let expected = held.replace(&format!("SAW_GUARD@{EARLIER}"), &format!("SAW_GUARD@{COMMIT}  # v1.4.0")).replace(EARLIER, COMMIT);
        assert_eq!(written(&plan), [(GATE_FILE.to_string(), expected.clone())], "{added}");
        let again = planned_on(&[(GATE_FILE, &expected)], &["main"]);
        assert_eq!((again.action, again.changes.len(), again.detail.is_some()), (SetupAction::UpToDate, 0, true), "{added}");
    }
}

#[test]
fn an_input_name_from_a_workflow_is_shown_without_its_control_characters() {
    let _sandbox = Isolated::new("gate-plan").unwrap();
    let plan = planned_on(&[(CI, &gate(COMMIT, &format!("          \"\\e[31mred\\u202e @someone\": x\n{REPORTS}")))], &["main"]);
    let said = plan.detail.unwrap();
    assert!(said.starts_with("passes `") && said.ends_with("`, which the action never receives") && !said.contains(['\u{1b}', '\u{202e}']), "{said:?}");
}

#[test]
fn only_a_step_loses_the_inputs_the_release_decides() {
    let _sandbox = Isolated::new("gate-plan").unwrap();
    let matrix = format!("    strategy:\n      matrix:\n        include:\n          - uses: Ndevu12/SAW_GUARD@{EARLIER}\n            with:\n              version: '0.20.1'\n");
    let held = gate(EARLIER, REPORTS).replace("    steps:\n", &format!("{matrix}    steps:\n"));
    let plan = planned_on(&[(CI, &held)], &["main"]);
    assert_eq!((plan.changes.len(), plan.not_moved), (0, Some(SurrogateText::from(CI))));
}

#[test]
fn a_command_that_installs_saw_moves_only_from_an_earlier_release_to_the_one_pinned() {
    let _sandbox = Isolated::new("gate-plan").unwrap();
    let running = |command: &str| format!("{}      - run: {command}\n", gate(EARLIER, REPORTS).trim_end_matches("# kept\n"));
    for (held, moved) in [
        ("pip install stayawakebot==0.20.1", "pip install stayawakebot==0.21.0"),
        ("(pip install stayawakebot==0.20.1); saw --version", "(pip install stayawakebot==0.21.0); saw --version"),
        ("pip install stayawakebot==0.20.1&&saw scan .", "pip install stayawakebot==0.21.0&&saw scan ."),
        ("pip install stayawakebot==0.22.0", "pip install stayawakebot==0.22.0"),
        ("pip install stayawakebot==0.20.1rc1", "pip install stayawakebot==0.20.1rc1"),
        ("pip install stayawakebot==0.20.*", "pip install stayawakebot==0.20.*"),
    ] {
        let plan = planned_on(&[(CI, &running(held))], &["main"]);
        assert_eq!(written(&plan), [(CI.to_string(), running(moved).replace(EARLIER, &format!("{COMMIT}  # v1.4.0")))], "{held}");
    }
}

#[test]
fn a_workflow_whose_bytes_a_rewrite_would_change_is_left_and_named() {
    let _sandbox = Isolated::new("gate-plan").unwrap();
    let plan = planned_on(&[(CI, &gate(EARLIER, REPORTS).replace("# kept", "# caf\u{fffd}"))], &["main"]);
    assert_eq!((plan.changes.len(), plan.not_moved), (0, Some(SurrogateText::from(CI))));
}

#[test]
fn a_branch_is_listed_so_that_only_pushes_to_it_run_the_gate() {
    let _sandbox = Isolated::new("gate-plan").unwrap();
    for (branch, listed) in [
        ("feature/login-2.0", "feature/login-2.0"), ("x]y", "\"x]y\""), ("&a", "\"&a\""), ("null", "\"null\""), ("on", "\"on\""), ("a,b", "\"a,b\""), ("2.0", "\"2.0\""), ("a#b", "\"a#b\""),
        ("C++", "\"C\\\\+\\\\+\""), ("!main", "\"\\\\!main\""), ("say\"hi", "\"say\\\"hi\""), ("été", "\"été\""), ("a\u{2028}b", "\"a\\u2028b\""),
    ] {
        let text = written(&planned_on(&[], &[branch])).remove(0).1;
        assert!(text.contains(&format!("    branches: [{listed}]\n")), "{branch}: {text}");
        let read = yaml::load(&text).unwrap();
        let pushes = read.get("on").or_else(|| read.as_map().and_then(|entries| entries.iter().find(|(_, held)| held.get("push").is_some()).map(|(_, held)| held.clone()))).unwrap();
        let branches = pushes.get("push").and_then(|push| push.get("branches")).unwrap();
        let read_back = branches.as_list().unwrap().iter().next().unwrap().as_text().map(|name| name.replace("\\+", "+").replace("\\!", "!"));
        assert_eq!(read_back.as_deref(), Some(branch));
        assert_eq!(planned_on(&[(GATE_FILE, &text)], &[branch]).action, SetupAction::UpToDate);
    }
}

#[test]
fn a_workflow_in_the_gates_place_is_never_overwritten() {
    let _sandbox = Isolated::new("gate-plan").unwrap();
    let plan = planned_on(&[(GATE_FILE, "on: push\njobs: {}\n")], &["main"]);
    assert_eq!((plan.action, plan.changes.is_empty()), (SetupAction::Occupied, true));
    assert!(plan_refusal(&plan).unwrap().with_surrogates_replaced().contains("not overwriting it"));
    assert_eq!(plan_refusal(&planned_on(&[], &["main"])), None);
}
