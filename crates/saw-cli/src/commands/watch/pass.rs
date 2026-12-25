//! One unattended pass of `saw watch`: end the running code saw has identified, remember the rest,
//! and leave to `saw harden` what needs privilege.

use std::collections::BTreeSet;
use std::path::PathBuf;

use saw_act::live_code_stop::{stop_live_code, Capture, HeldCode, ProcessControl};
use saw_domains::host::live_code::{fingerprint, LiveCode, LiveCodeFinder};
use saw_domains::host::seen_running::{load, record, save, RecordState, SeenNow};
use saw_platform::processes::{Hold, Look, Process, Snapshot};
use saw_utils::local_time::{iso_text, Now};

const CLEAN: u8 = 0;
const FINDINGS: u8 = 1;
const INCOMPLETE: u8 = 2;

/// What a pass can find.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassEvent {
    Ended,
    Returned,
    Left,
    Unnamed,
    Quiet,
    NotRead,
    PassFailed,
    NotRemembered,
    Hidden,
}

impl PassEvent {
    /// Return the event's name, as saw records it.
    pub fn name(self) -> &'static str {
        match self {
            PassEvent::Ended => "ended",
            PassEvent::Returned => "returned",
            PassEvent::Left => "left",
            PassEvent::Unnamed => "unnamed",
            PassEvent::Quiet => "quiet",
            PassEvent::NotRead => "not-read",
            PassEvent::PassFailed => "pass-failed",
            PassEvent::NotRemembered => "not-remembered",
            PassEvent::Hidden => "not-read",
        }
    }

    /// Return the sentence that tells the operator of the event.
    pub fn sentence(self) -> &'static str {
        match self {
            PassEvent::Ended => "Code running on this machine was stopped.",
            PassEvent::Returned => "It has been stopped here before and is running again. Run `saw harden`, then `saw audit` to find what brings it back.",
            PassEvent::Left => "Something running here could not be stopped. Run `saw harden`.",
            PassEvent::Unnamed => "Suspicious code is running here. Run `saw audit` to see it.",
            PassEvent::Quiet => "Nothing on this machine is running code it should not.",
            PassEvent::NotRead => "Running processes could not be read on this pass. Run `saw watch status`.",
            PassEvent::PassFailed => "`saw watch` could not finish a pass. Run `saw watch status`.",
            PassEvent::Hidden => "Some processes running here are hidden from `saw watch`, so it could not check them all. Run `sudo saw audit`.",
            PassEvent::NotRemembered => {
                "`saw watch` could not keep its record of what it stopped, so code that comes back may not be recognised. Run `saw audit`."
            }
        }
    }
}

/// What a pass reads and acts through.
pub struct PassNeeds<'a> {
    pub look: &'a mut dyn FnMut(&mut dyn FnMut(&Process) -> bool) -> Look,
    pub finder: &'a mut LiveCodeFinder,
    pub control: &'a dyn ProcessControl,
    pub protected: BTreeSet<u32>,
    pub own_account: Option<i64>,
    pub record_path: PathBuf,
    pub capture_folder: PathBuf,
    pub now: Now,
}

/// What a stop did to the identified code: the fingerprints whose processes all ended, and those
/// still running in a process that was there before the stop.
#[derive(Debug, Default)]
struct StopOutcome {
    ended: BTreeSet<String>,
    survived: BTreeSet<String>,
}

/// Make one pass, giving the exit status and the lines an operator reads.
pub fn watch_once(needs: PassNeeds<'_>) -> (u8, String) {
    let (status, events) = make_pass(needs);
    (status, events.iter().map(|event| event.sentence()).collect::<Vec<_>>().join("\n"))
}

/// Make one pass, giving the exit status and what it found. An unreadable table or a stopped look
/// fails the pass.
pub fn make_pass(needs: PassNeeds<'_>) -> (u8, Vec<PassEvent>) {
    let PassNeeds { look, finder, control, protected, own_account, record_path, capture_folder, now } = needs;
    let Look { snapshot, unread, hidden } = look(&mut |process| finder.confirms(process));
    if !snapshot.supported || snapshot.processes.is_empty() {
        return (INCOMPLETE, vec![PassEvent::NotRead]);
    }
    let before = load(&record_path);
    let found = finder.find(&snapshot);
    drop(snapshot);
    let Ok(findings) = found else { return (INCOMPLETE, vec![PassEvent::PassFailed]) };
    let mut not_all_graded = !findings.not_graded.is_empty();
    let mut seen = findings.found;
    for live in seen.iter_mut().filter(|live| !live.confirmed) {
        if let Some(identity) = live.process.identity.as_mut() {
            identity.hold = Hold::default();
        }
    }
    let identified: Vec<&LiveCode> = seen.iter().filter(|live| live.confirmed).collect();
    let (stamp, capture_stamp) = stamps(&now);

    let mut ending = None;
    let mut outcome = StopOutcome::default();
    let mut table_unread = unread > 0;
    if !identified.is_empty() {
        let judged: Vec<HeldCode> = identified.iter().map(|live| held_code((*live).clone())).collect();
        let mut find_confirmed = || -> Result<Vec<HeldCode>, ()> {
            let Look { snapshot, unread, .. } = look(&mut |process| finder.confirms(process));
            table_unread |= unread > 0;
            if !snapshot.supported || snapshot.processes.is_empty() {
                table_unread = true;
                return Ok(Vec::new());
            }
            let findings = finder.find(&snapshot).map_err(|_| ())?;
            not_all_graded |= !findings.not_graded.is_empty();
            let mut found: Vec<HeldCode> = findings.found.into_iter().filter(|live| live.confirmed).map(held_code).collect();
            for earlier in &judged {
                if !found.iter().any(|item| item.pid == earlier.pid) && still_running(&snapshot, earlier) {
                    found.push(earlier.clone());
                }
            }
            Ok(found)
        };
        let capture = Capture { folder: &capture_folder, stamp: &capture_stamp };
        let Ok(done) = stop_live_code(&mut find_confirmed, control, &protected, own_account, &capture, None) else {
            return (INCOMPLETE, vec![PassEvent::PassFailed]);
        };
        ending = Some(done);
        let after = running_after(look);
        table_unread |= after.is_none();
        outcome = what_the_stop_did(&identified, after.as_ref());
    }

    let ended_something = ending.as_ref().is_some_and(|done| done.ended > 0);
    let ended_keys: Vec<String> = outcome.ended.iter().cloned().collect();
    let sightings: Vec<SeenNow<'_>> = seen.iter().map(SeenNow::from).collect();
    let kept = save(&record(&before, &sightings, &ended_keys, &stamp), &record_path);
    let remembered = kept && matches!(before.state, RecordState::Loaded | RecordState::Absent);
    let came_back = identified.iter().any(|live| before.came_back(&fingerprint(&live.code)));
    let unfinished = ending.as_ref().is_some_and(|done| !done.finished() || !outcome.survived.is_empty());

    let mut events = Vec::new();
    if ended_something {
        events.push(PassEvent::Ended);
    }
    if came_back {
        events.push(PassEvent::Returned);
    }
    if unfinished {
        events.push(PassEvent::Left);
    }
    if seen.len() > identified.len() {
        events.push(PassEvent::Unnamed);
    }
    if !remembered {
        events.push(PassEvent::NotRemembered);
    }
    if table_unread {
        events.push(PassEvent::NotRead);
    }
    if hidden {
        events.push(PassEvent::Hidden);
    }
    if not_all_graded {
        events.push(PassEvent::PassFailed);
    }
    if events.is_empty() {
        events.push(PassEvent::Quiet);
    }
    if unfinished || !remembered || not_all_graded || table_unread || hidden {
        return (INCOMPLETE, events);
    }
    (if identified.is_empty() { CLEAN } else { FINDINGS }, events)
}

/// Write the pass's time in the record's stamp and in a capture's name.
pub(crate) fn stamps(now: &Now) -> (String, String) {
    let whole_seconds = now.utc_microseconds.div_euclid(1_000_000) * 1_000_000;
    let stamp = iso_text(&Now { utc_microseconds: whole_seconds, local_offset_seconds: 0 });
    let capture: String = stamp.chars().take(19).filter(|letter| *letter != '-' && *letter != ':').collect();
    (stamp, format!("{capture}Z"))
}

pub(crate) fn held_code(live: LiveCode) -> HeldCode {
    let program = live.process.program().unwrap_or_default().to_string();
    HeldCode { pid: live.process.pid, identity: live.process.identity, code: live.code, program, confirmed: live.confirmed }
}

/// Tell whether the process a piece of code was judged in still runs: the same pid and start.
fn still_running(snapshot: &Snapshot, judged: &HeldCode) -> bool {
    let Some(known) = &judged.identity else { return false };
    snapshot.processes.iter().any(|process| process.identity.as_ref().is_some_and(|now| !now.zombie && now.pid == known.pid && now.start_time == known.start_time))
}

/// Read which processes run after a stop, by pid and start, none for a table that could not be read.
fn running_after(look: &mut dyn FnMut(&mut dyn FnMut(&Process) -> bool) -> Look) -> Option<BTreeSet<(u32, Option<i64>)>> {
    let Look { snapshot, unread, .. } = look(&mut |_| false);
    if unread > 0 || !snapshot.supported || snapshot.processes.is_empty() {
        return None;
    }
    let alive = snapshot.processes.iter().filter(|process| !process.identity.as_ref().is_some_and(|identity| identity.zombie));
    Some(alive.map(|process| (process.pid, process.identity.as_ref().map(|identity| identity.start_time))).collect())
}

/// Compare the identified processes before a stop with every process after it, matching each by pid
/// and start time whatever it now runs: code restarted in a new process counts as ended.
fn what_the_stop_did(identified: &[&LiveCode], after: Option<&BTreeSet<(u32, Option<i64>)>>) -> StopOutcome {
    let Some(later) = after else { return StopOutcome::default() };
    let mut outcome = StopOutcome::default();
    let mut gone = BTreeSet::new();
    for live in identified {
        if later.contains(&process_identity(live)) {
            outcome.survived.insert(fingerprint(&live.code));
        } else {
            gone.insert(fingerprint(&live.code));
        }
    }
    outcome.ended = gone.difference(&outcome.survived).cloned().collect();
    outcome
}

fn process_identity(live: &LiveCode) -> (u32, Option<i64>) {
    (live.process.pid, live.process.identity.as_ref().map(|identity| identity.start_time))
}
