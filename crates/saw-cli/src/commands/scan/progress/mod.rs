//! Tells a `saw scan` run's progress the way its streams ask: progress events, the live board a
//! terminal shows, or a plain line once each of several targets finishes.

mod board_lines;
mod event_lines;
mod plain_lines;

use std::io::{self, Write};

use saw_engine::planner::PlannedTarget;
use saw_engine::policy::Policy;
use saw_engine::scan::{ScanSession, TargetScan};
use saw_platform::env::Environment;
use saw_platform::terminal::columns;
use saw_present::live_output::{SharedStream, SweepBoard};
use saw_present::progress_events::{Pace, ProgressEvents};

use board_lines::BoardLines;
use event_lines::EventLines;
use plain_lines::PlainLines;

/// The word the board's header names a scan's work by.
const VERB: &str = "Scanning";

/// Where a run's progress goes: its events, the error stream it shares with them, whether that
/// stream shows live output and colour, and the environment the terminal's width is read from.
pub struct RunProgress<'r, 'e, 'o> {
    pub events: &'r ProgressEvents<'e>,
    pub stream: &'r SharedStream<'o>,
    pub pace: &'r Pace,
    pub live: bool,
    pub colour: bool,
    pub environment: &'r Environment,
}

/// Scan the planned targets in a session, telling their progress the way the run asks.
pub fn scans_told(session: &ScanSession, policy: &Policy, date_findings: bool, targets: &[PlannedTarget], progress: &RunProgress<'_, '_, '_>, err: &mut dyn Write) -> io::Result<Vec<TargetScan>> {
    if progress.events.enabled() {
        let mut told = EventLines::new(progress.events, progress.pace);
        return Ok(session.scan_targets(policy, date_findings, targets, &mut told));
    }
    if progress.live && targets.len() > 1 {
        let environment = progress.environment.clone();
        let board = SweepBoard::new(VERB, targets.len(), Box::new(move || columns(&environment)), progress.colour);
        let mut told = BoardLines::new(&board);
        return Ok(board.drawn_while(&mut progress.stream.writer(), || session.scan_targets(policy, date_findings, targets, &mut told)));
    }
    let mut told = PlainLines::new(err);
    let scans = session.scan_targets(policy, date_findings, targets, &mut told);
    told.unwritten().map_or(Ok(scans), Err)
}
