//! A signal reaches only the process that was judged: through its hold, never to a later process
//! given the same pid, start and account, and a process with no hold is refused. Nothing is
//! signalled: the delivery is a stand-in that notes where each signal would go.

#![cfg(target_os = "linux")]

use std::cell::RefCell;
use std::sync::Arc;

use saw_platform::processes::hold::open_pidfd;
use saw_platform::processes::stopping::{send_with, Outcome, Target};
use saw_platform::processes::{Hold, Identity, Reading};

const STOP: i32 = libc::SIGSTOP;

fn judged(held: bool) -> Identity {
    let pidfd = held.then(|| Arc::new(open_pidfd(saw_platform::programs::process_id()).expect("a pidfd on this test's own process")));
    Identity { pid: 4242, ppid: 1, uid: 501, start_time: 7, zombie: false, held_uids: Vec::new(), hold: Hold { pidfd, ..Hold::default() } }
}

/// The pid now names a process with the same start and account as the judged one.
fn same_looking(pid: u32) -> (Option<Identity>, Reading) {
    (Some(Identity { pid, hold: Hold::default(), ..judged(false) }), Reading::Running)
}

fn sent(known: &Identity, held_answer: Result<(), i32>) -> (Outcome, Vec<&'static str>) {
    let deliveries = RefCell::new(Vec::new());
    let deliver = |target: Target<'_>, _signal: i32| match target {
        Target::Held(_) => {
            deliveries.borrow_mut().push("held");
            held_answer
        }
        Target::Pid(_) => {
            deliveries.borrow_mut().push("pid");
            Ok(())
        }
    };
    let outcome = send_with(known, STOP, &same_looking, &deliver);
    (outcome, deliveries.into_inner())
}

#[test]
fn a_judged_process_that_ended_is_never_mistaken_for_a_later_one_on_its_pid() {
    assert_eq!(sent(&judged(true), Err(libc::ESRCH)), (Outcome::AlreadyGone, vec!["held"]));
}

#[test]
fn a_process_with_no_hold_is_refused_unsignalled() {
    assert_eq!(sent(&judged(false), Ok(())), (Outcome::Refused, vec![]));
}

#[test]
fn a_held_process_is_signalled_through_its_hold() {
    assert_eq!(sent(&judged(true), Ok(())), (Outcome::Signalled, vec!["held"]));
}
