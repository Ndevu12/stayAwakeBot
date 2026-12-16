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
