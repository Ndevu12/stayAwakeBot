//! One unattended pass of `saw watch`: end the running code saw has identified, remember the rest,
//! and leave to `saw harden` what needs privilege.

use std::collections::BTreeSet;
use std::path::PathBuf;

use saw_act::live_code_stop::{stop_live_code, Capture, HeldCode, ProcessControl};
use saw_domains::host::live_code::{fingerprint, LiveCode, LiveCodeFinder};
use saw_domains::host::seen_running::{load, record, save, RecordState, SeenNow};
use saw_platform::processes::Snapshot;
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
            PassEvent::NotRemembered => {
                "`saw watch` could not keep its record of what it stopped, so code that comes back may not be recognised. Run `saw audit`."
            }
        }
    }
}

/// What a pass reads and acts through.
pub struct PassNeeds<'a> {
    pub look: &'a mut dyn FnMut() -> Snapshot,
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
    let snapshot = look();
    if !snapshot.supported || snapshot.processes.is_empty() {
        return (INCOMPLETE, vec![PassEvent::NotRead]);
    }
    let before = load(&record_path);
    let Ok(findings) = finder.find(&snapshot) else { return (INCOMPLETE, vec![PassEvent::PassFailed]) };
    let mut not_all_graded = !findings.not_graded.is_empty();
    let seen = findings.found;
    let identified: Vec<&LiveCode> = seen.iter().filter(|live| live.confirmed).collect();
    let (stamp, capture_stamp) = stamps(&now);

    let mut ending = None;
    let mut outcome = StopOutcome::default();
    if !identified.is_empty() {
        let mut find_confirmed = || -> Result<Vec<HeldCode>, ()> {
            let findings = finder.find(&look()).map_err(|_| ())?;
            not_all_graded |= !findings.not_graded.is_empty();
            Ok(findings.found.into_iter().filter(|live| live.confirmed).map(held_code).collect())
        };
        let capture = Capture { folder: &capture_folder, stamp: &capture_stamp };
        let Ok(done) = stop_live_code(&mut find_confirmed, control, &protected, own_account, &capture) else {
            return (INCOMPLETE, vec![PassEvent::PassFailed]);
        };
        ending = Some(done);
        let after = look_again(look, finder);
        outcome = what_the_stop_did(&identified, after.as_deref());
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
    if not_all_graded {
        events.push(PassEvent::PassFailed);
    }
    if events.is_empty() {
        events.push(PassEvent::Quiet);
    }
    if unfinished || !remembered || not_all_graded {
        return (INCOMPLETE, events);
    }
    (if identified.is_empty() { CLEAN } else { FINDINGS }, events)
}

/// Write the pass's time in the record's stamp and in a capture's name.
fn stamps(now: &Now) -> (String, String) {
    let whole_seconds = now.utc_microseconds.div_euclid(1_000_000) * 1_000_000;
    let stamp = iso_text(&Now { utc_microseconds: whole_seconds, local_offset_seconds: 0 });
    let capture: String = stamp.chars().take(19).filter(|letter| *letter != '-' && *letter != ':').collect();
    (stamp, format!("{capture}Z"))
}

fn held_code(live: LiveCode) -> HeldCode {
    let program = live.process.program().unwrap_or_default().to_string();
    HeldCode { pid: live.process.pid, identity: live.process.identity, code: live.code, program, confirmed: live.confirmed }
}

/// Look again for identified code after a stop, none for a table that could not be read.
fn look_again(look: &mut dyn FnMut() -> Snapshot, finder: &mut LiveCodeFinder) -> Option<Vec<LiveCode>> {
    let snapshot = look();
    if !snapshot.supported || snapshot.processes.is_empty() {
        return None;
    }
    Some(finder.find(&snapshot).ok()?.found.into_iter().filter(|live| live.confirmed).collect())
}

/// Compare the identified processes before a stop with those after it, matching each by pid and
/// start time: code restarted in a new process counts as ended.
fn what_the_stop_did(identified: &[&LiveCode], after: Option<&[LiveCode]>) -> StopOutcome {
    let Some(after) = after else { return StopOutcome::default() };
    let later: BTreeSet<(u32, Option<i64>)> = after.iter().map(process_identity).collect();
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
