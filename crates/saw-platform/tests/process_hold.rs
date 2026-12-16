//! A signal reaches the judged process only through its hold, never a later one on its pid, and an
//! unheld process is refused. The delivery is a stand-in: nothing is signalled.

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

/// The pid now names a process with the judged one's start and account.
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

#[test]
fn a_hold_names_the_process_it_holds_and_no_other() {
    let own = saw_platform::programs::process_id();
    let pidfd = open_pidfd(own).expect("a pidfd on this test's own process");
    assert!(saw_platform::processes::hold::pidfd_names(&pidfd, own));
    assert!(!saw_platform::processes::hold::pidfd_names(&pidfd, own + 1));
    assert!(saw_platform::processes::hold::proc_is_this_processes());
    assert_eq!(saw_platform::processes::hold::fdinfo_pid("pos:\t0\nflags:\t02000002\nPid:\t4242\nNSpid:\t4242\n"), Some(4242));
    assert_eq!(saw_platform::processes::hold::fdinfo_pid("Pid:\t-1\n"), Some(-1));
    assert_eq!(saw_platform::processes::hold::fdinfo_pid("pos:\t0\n"), None);
}

#[test]
fn a_handle_holds_the_listed_process_only_when_its_creation_time_matches() {
    use saw_platform::processes::hold::{creation_confirms, file_time_as_unix_milliseconds, through_hold};
    assert_eq!(file_time_as_unix_milliseconds(116_444_736_000_000_000), 0);
    assert_eq!(file_time_as_unix_milliseconds(116_444_736_000_000_000 + 17_970_000_001_234_567), 1_797_000_000_123);
    assert!(creation_confirms(1_797_000_000_123, Some(1_797_000_000_123)));
    assert!(!creation_confirms(1_797_000_000_123, Some(1_797_000_000_124)));
    assert!(!creation_confirms(1_797_000_000_123, None));
    let acted = std::cell::Cell::new(false);
    assert_eq!(through_hold(None::<&u8>, |_| { acted.set(true); Outcome::Signalled }), Outcome::Refused);
    assert!(!acted.get());
    assert_eq!(through_hold(Some(&1u8), |_| Outcome::Signalled), Outcome::Signalled);
}
