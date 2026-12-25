//! Giving the editor controls back reports what was put back and gives its exit status.

use saw_model::editor_controls::EditorsTakenBack;
use saw_present::harden::editors_given_back_report;

#[test]
fn each_give_back_reads_and_exits_as_main() {
    let kept = EditorsTakenBack { kept: vec!["f: k".into()], ..EditorsTakenBack::default() };
    let failed = EditorsTakenBack { failed: vec!["f: k".into()], ..EditorsTakenBack::default() };
    let unreadable = EditorsTakenBack { unreadable_record: true, ..EditorsTakenBack::default() };
    let all_back = EditorsTakenBack::default();
    assert!(editors_given_back_report(Some(&all_back)).starts_with("The editor settings saw changed are back"));
    assert!(editors_given_back_report(Some(&kept)).ends_with("\n\nAn editor setting was left as it is. Run `saw audit`."));
    assert!(editors_given_back_report(Some(&failed)).starts_with("An editor setting saw changed could not be put back"));
    assert_eq!(editors_given_back_report(Some(&unreadable)), editors_given_back_report(None));
    let statuses: Vec<u8> = [Some(&all_back), Some(&kept), Some(&failed), Some(&unreadable), None].into_iter().map(EditorsTakenBack::given_back_status).collect();
    assert_eq!(statuses, [0, 0, 3, 3, 3]);
}

#[test]
fn the_agent_passes_add_main_lines() {
    use saw_model::agent_approvals::{AgentOutcome, AgentState, AgentsCorrected, AgentsTakenBack};
    use saw_present::harden::{agents_settled_lines, agents_taken_back_line};
    let outcome = |state| AgentOutcome { name: String::new(), path: Default::default(), state, detail: String::new() };
    let withdrawn = AgentsCorrected { outcomes: vec![outcome(AgentState::Withdrawn)] };
    let stuck = AgentsCorrected { outcomes: vec![outcome(AgentState::NotWritten)] };
    assert_eq!(agents_settled_lines(Some(&withdrawn)), ["An AI agent here could run commands without asking. That is now off."]);
    assert_eq!(agents_settled_lines(Some(&stuck)), ["An AI agent here still runs commands without asking. Run `saw audit`."]);
    assert_eq!(agents_settled_lines(None), agents_settled_lines(Some(&stuck)));
    assert!(agents_settled_lines(Some(&AgentsCorrected::default())).is_empty());
    let failed = AgentsTakenBack { failed: vec!["/x".into()], ..AgentsTakenBack::default() };
    assert!(agents_taken_back_line(Some(&failed)).unwrap().starts_with("An AI agent setting saw changed could not be put back"));
    assert_eq!(agents_taken_back_line(Some(&AgentsTakenBack::default())), None);
    assert!(agents_taken_back_line(None).unwrap().starts_with("The AI agent settings saw changed could not be looked up"));
}

#[test]
fn a_control_that_could_not_be_placed_says_why_and_sends_nowhere_else() {
    use saw_model::harden::{LiveCodeStop, PutInPlace};
    use saw_model::host_denials::{DenialOutcome, DenialState};
    use saw_present::harden::put_in_place_report;
    let stuck = |detail| DenialOutcome::new(std::path::Path::new("/somewhere/guarded"), DenialState::Occupied, detail);
    let run = |outcomes| PutInPlace { stop: LiveCodeStop::NoneFound, outcomes, hooks: None, watch: None, watch_supported: false, editors: None, agents: None, hooks_altered: false, hooks_run_saw: false };
    let (_, one) = put_in_place_report(&run(vec![stuck("already had something in it, so it was not changed")]), "sudo saw");
    assert!(one.contains("A control could not be placed: already had something in it, so it was not changed."), "{one}");
    let (_, two) = put_in_place_report(&run(vec![stuck("could not be read"), stuck("could not be read")]), "sudo saw");
    assert!(two.contains("2 controls could not be placed: could not be read."), "{two}");
    for said in [one, two] {
        assert!(!said.contains("to see what") && !said.contains("/somewhere/guarded"), "{said}");
    }
}
