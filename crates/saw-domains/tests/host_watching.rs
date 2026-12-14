//! The `saw watch` self-check: a schedule that is gone or stopped, and what the watcher left open.

use std::cell::RefCell;

use saw_domains::host::document::WHAT_A_CLEAN_AUDIT_MEANS;
use saw_domains::host::models::ids_of;
use saw_domains::host::outcome::CheckStopped;
use saw_domains::host::watching::{check_self_check, OpenMatter, ScheduleState, WatchSources, CAME_BACK_ID, NOT_STOPPED_ID, STOPPED_ID};

struct Machine {
    supported: bool,
    placed: bool,
    verdict: ScheduleState,
    running: bool,
    open: Vec<OpenMatter>,
    asked_held: RefCell<Option<bool>>,
    unreadable_record: bool,
}

impl Machine {
    fn placed(verdict: ScheduleState, running: bool, open: Vec<OpenMatter>) -> Machine {
        Machine { supported: true, placed: true, verdict, running, open, asked_held: RefCell::new(None), unreadable_record: false }
    }
}

impl WatchSources for Machine {
    fn supported(&self) -> Result<bool, CheckStopped> {
        Ok(self.supported)
    }
    fn placed(&self) -> Result<bool, CheckStopped> {
        Ok(self.placed)
    }
    fn verdict(&self) -> Result<ScheduleState, CheckStopped> {
        Ok(self.verdict)
    }
    fn running(&self) -> Result<bool, CheckStopped> {
        Ok(self.running)
    }
    fn open_matters(&self, held: bool) -> Result<Vec<OpenMatter>, CheckStopped> {
        *self.asked_held.borrow_mut() = Some(held);
        if self.unreadable_record {
            return Err(CheckStopped { kind: "PermissionError".into(), message: "denied".into() });
        }
        Ok(self.open.clone())
    }
}

#[test]
fn a_held_schedule_with_nothing_open_reports_nothing() {
    let machine = Machine::placed(ScheduleState::Pristine, true, Vec::new());
    assert_eq!(check_self_check(&machine).unwrap(), Vec::new());
    assert_eq!(*machine.asked_held.borrow(), Some(true));
}

#[test]
fn an_unsupported_system_is_not_asked_anything_else() {
    let machine = Machine { supported: false, ..Machine::placed(ScheduleState::Absent, false, vec![OpenMatter::CameBack]) };
    assert_eq!(check_self_check(&machine).unwrap(), Vec::new());
    assert_eq!(*machine.asked_held.borrow(), None);
}

#[test]
fn a_schedule_in_place_but_not_running_is_stopped_and_one_that_changed_is_gone() {
    let stopped = check_self_check(&Machine::placed(ScheduleState::Pristine, false, Vec::new())).unwrap();
    assert_eq!((stopped[0].title.as_str(), stopped[0].detail.as_str()), (Some("`saw watch` stopped running"), Some("It is in place but is not running.")));
    for state in [ScheduleState::Altered, ScheduleState::Absent, ScheduleState::Unreadable] {
        let gone = check_self_check(&Machine::placed(state, true, Vec::new())).unwrap();
        assert_eq!(ids_of(&gone), [STOPPED_ID]);
        assert_eq!(gone[0].title.as_str(), Some("`saw watch` is gone"));
        assert_eq!(gone[0].reference.as_ref().and_then(|reference| reference.as_str()), Some(WHAT_A_CLEAN_AUDIT_MEANS));
    }
}

#[test]
fn open_matters_follow_the_schedule_in_a_fixed_order() {
    let open = vec![OpenMatter::NotShown, OpenMatter::NotStopped, OpenMatter::CameBack, OpenMatter::NotChecking];
    let machine = Machine { placed: false, ..Machine::placed(ScheduleState::Pristine, true, open) };
    let issues = check_self_check(&machine).unwrap();
    assert_eq!(ids_of(&issues), [STOPPED_ID, CAME_BACK_ID, NOT_STOPPED_ID]);
    assert_eq!(issues[0].remediation.as_str(), Some("Run `saw watch stop`, then `saw watch`."));
    assert_eq!(*machine.asked_held.borrow(), Some(false));
}

#[test]
fn a_record_that_cannot_be_read_stops_the_check() {
    let machine = Machine { unreadable_record: true, ..Machine::placed(ScheduleState::Pristine, true, Vec::new()) };
    assert_eq!(check_self_check(&machine).unwrap_err().kind, "PermissionError");
}
