//! A stop acts only on identified code or the acting account's own processes, ends children first,
//! and reports as not finished whatever it could not confirm ended.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use saw_act::live_code_stop::{stop_live_code, Capture, HeldCode, ProcessControl};
use saw_platform::processes::stopping::Outcome;
use saw_platform::processes::Identity;
use saw_platform::sandbox::Isolated;

/// A stand-in control that answers as told, notes each call and signals nothing.
#[derive(Default)]
struct StandIn {
    freezes: BTreeMap<u32, Outcome>,
    survivors: BTreeSet<u32>,
    calls: RefCell<Vec<(&'static str, u32)>>,
}

impl ProcessControl for StandIn {
    fn freeze(&self, process: &Identity) -> Outcome {
        self.calls.borrow_mut().push(("freeze", process.pid));
        self.freezes.get(&process.pid).copied().unwrap_or(Outcome::Signalled)
    }

    fn end(&self, process: &Identity) -> Outcome {
        self.calls.borrow_mut().push(("end", process.pid));
        Outcome::Signalled
    }

    fn has_ended(&self, process: &Identity) -> bool {
        self.calls.borrow_mut().push(("has_ended", process.pid));
        !self.survivors.contains(&process.pid)
    }
}

fn held(pid: u32, ppid: u32, uid: i64, confirmed: bool) -> HeldCode {
    let identity = Identity { pid, ppid, uid, start_time: 7, zombie: false, held_uids: Vec::new(), hold: Default::default() };
    HeldCode { pid, identity: Some(identity), code: format!("code {pid}"), program: "node".to_string(), confirmed }
}

/// Run a stop over a table that holds the given code until the stop has looked twice, then nothing.
fn stop(control: &StandIn, table: Vec<HeldCode>, own_account: Option<i64>, protected: &[u32]) -> (saw_act::live_code_stop::Ending, Isolated) {
    let isolated = Isolated::new("live-code-stop").unwrap();
    let folder = isolated.root().join("captured");
    let mut looks = 0;
    let mut find = || -> Result<Vec<HeldCode>, ()> {
        looks += 1;
        Ok(if looks <= 2 { table.clone() } else { Vec::new() })
    };
    let protected: BTreeSet<u32> = protected.iter().copied().collect();
    let ending = stop_live_code(&mut find, control, &protected, own_account, &Capture { folder: &folder, stamp: "20261216T000000Z" }).unwrap();
    (ending, isolated)
}

#[test]
fn only_identified_code_is_touched_in_another_accounts_process() {
    let control = StandIn::default();
    let (ending, _isolated) = stop(&control, vec![held(10, 1, 501, true), held(11, 1, 0, false)], Some(501), &[]);
    assert_eq!(*control.calls.borrow(), vec![("freeze", 10), ("end", 10), ("has_ended", 10)]);
    assert_eq!(ending.left_unidentified, vec![11]);
    assert!(!ending.finished());
}

#[test]
fn unidentified_code_is_left_when_no_account_is_known() {
    let control = StandIn::default();
    let (ending, _isolated) = stop(&control, vec![held(11, 1, 501, false)], None, &[]);
    assert!(control.calls.borrow().is_empty());
    assert_eq!(ending.left_unidentified, vec![11]);
}

#[test]
fn children_end_before_parents_and_a_capture_is_written() {
    let control = StandIn::default();
    let (ending, _isolated) = stop(&control, vec![held(10, 1, 501, true), held(20, 10, 501, true), held(30, 20, 501, true)], None, &[]);
    let ends: Vec<u32> = control.calls.borrow().iter().filter(|(call, _)| *call == "end").map(|(_, pid)| *pid).collect();
    assert_eq!(ends, vec![30, 20, 10]);
    assert_eq!(ending.ended, 3);
    let captured = ending.captured.clone().unwrap();
    assert!(std::fs::read_to_string(&captured).unwrap().contains("\"representative_pid\": 10"));
}

#[test]
fn a_process_not_confirmed_ended_is_not_finished() {
    let control = StandIn { survivors: [10].into(), ..StandIn::default() };
    let (ending, _isolated) = stop(&control, vec![held(10, 1, 501, true)], None, &[]);
    assert_eq!((ending.ended, ending.survived.clone(), ending.frozen_left.clone()), (0, vec![10], vec![10]));
    assert!(!ending.finished());
}

#[test]
fn a_process_that_needs_privilege_is_refused_without_asking() {
    let control = StandIn { freezes: [(10, Outcome::NeedsPrivilege)].into(), ..StandIn::default() };
    let (ending, _isolated) = stop(&control, vec![held(10, 1, 0, true)], None, &[]);
    assert_eq!(*control.calls.borrow(), vec![("freeze", 10)]);
    assert_eq!((ending.asked_for.clone(), ending.refused.clone()), (vec![10], vec![10]));
    assert!(!ending.finished());
}

#[test]
fn a_protected_process_is_never_signalled() {
    let control = StandIn::default();
    let (ending, _isolated) = stop(&control, vec![held(10, 1, 501, true)], None, &[10]);
    assert!(control.calls.borrow().is_empty());
    assert!(ending.quiet && ending.ended == 0);
}

#[test]
fn saws_own_process_is_never_signalled_whatever_the_caller_protects() {
    let control = StandIn::default();
    let (ending, _isolated) = stop(&control, vec![held(saw_platform::programs::process_id(), 1, 501, true)], None, &[]);
    assert!(control.calls.borrow().is_empty());
    assert_eq!(ending.ended, 0);
}

#[test]
fn nothing_is_stopped_when_saws_own_processes_cannot_be_told() {
    let control = StandIn::default();
    let isolated = Isolated::new("live-code-stop-unknown-own").unwrap();
    let folder = isolated.root().join("captured");
    let mut find = || -> Result<Vec<HeldCode>, ()> { Ok(vec![held(10, 1, 501, true)]) };
    let capture = Capture { folder: &folder, stamp: "20261216T000000Z" };
    let ending = saw_act::live_code_stop::stop_live_code_keeping(&mut find, &control, None, &BTreeSet::new(), None, &capture).unwrap();
    assert!(control.calls.borrow().is_empty());
    assert_eq!(ending.refused, vec![10]);
    assert!(!ending.finished());
}
