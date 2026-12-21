//! The arrival record keeps each delivery's files once between runs and reads back only what it
//! wrote.

use saw_act::fix::arrival_decisions::{Decision, add_decisions, read_decisions};
use saw_act::fix::arrival_record::{keep_only, read_all, write};
use saw_model::fix_report::questions::{ArrivedFile, DeliveryQuestion};
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;

fn delivery(files: &[&str]) -> DeliveryQuestion {
    let files = files.iter().map(|path| ArrivedFile { path: SurrogateText::from(*path), blob: "b".repeat(40) }).collect();
    DeliveryQuestion { commit: "a".repeat(40), date: "d".into(), subject: "s".into(), removing: vec![SurrogateText::from("evil.js")], files, ..Default::default() }
}

#[test]
fn a_written_record_merges_files_and_reads_back() {
    let sandbox = Isolated::new("arrival-record").unwrap();
    let env = sandbox.sandbox().env();
    let folder = env.xdg_state_home().join("saw/amend/o-r/run");
    write(&folder, &[delivery(&["x"])]).unwrap();
    let path = write(&folder, &[delivery(&["x", "y"])]).unwrap();
    let (records, unreadable) = read_all(env, "o/r");
    assert!(unreadable.is_empty());
    assert_eq!(records[0].deliveries[0].files.len(), 2);
    assert!(records[0].deliveries[0].recorded);
    assert!(keep_only(&records[0], &[delivery(&[])]));
    assert!(!path.exists());
}

#[test]
fn a_record_in_another_format_is_unreadable() {
    let sandbox = Isolated::new("arrival-record-format").unwrap();
    let env = sandbox.sandbox().env();
    sandbox.file("home/.local/state/saw/amend/o-r/run/arrivals.json", b"{\"format\": 2, \"deliveries\": []}").unwrap();
    let (records, unreadable) = read_all(env, "o/r");
    assert!(records.is_empty() && unreadable.len() == 1);
}

#[test]
fn a_later_decision_replaces_the_earlier_one_for_the_same_file() {
    let sandbox = Isolated::new("arrival-decisions").unwrap();
    let env = sandbox.sandbox().env();
    let decision = |answer: &str| Decision { path: SurrogateText::from("x"), blob: "b".repeat(40), forms: vec!["a".repeat(40)], decision: answer.into() };
    assert!(add_decisions(env, "o/r", &[decision("keep")]));
    assert!(add_decisions(env, "o/r", &[decision("take-out")]));
    assert_eq!(read_decisions(env, "o/r"), (vec![decision("take-out")], true));
}
