//! Tells a `saw scan` run's progress the way its streams ask: progress events, the live board or the
//! spinner a terminal shows, or a plain line once each of several targets finishes.

mod board_lines;
mod event_lines;
mod plain_lines;
mod spinner_line;

use std::io::{self, Write};

use saw_engine::planner::PlannedTarget;
use saw_engine::policy::Policy;
use saw_engine::scan::{ScanProgress, ScanSession, TargetScan};
use saw_platform::env::Environment;
use saw_platform::terminal::columns;
use saw_present::progress_events::{Pace, ProgressEvents};
use saw_present::scan_output::progress_words::SCANNING;
use saw_ui::live_output::{SharedStream, SpinnerLabel, SweepBoard, show_labelled_spinner_while};

use board_lines::BoardLines;
use event_lines::EventLines;
use plain_lines::PlainLines;
use spinner_line::SpinnerLine;

/// The fewest targets a local run shows the live board for.
const SEVERAL: usize = 2;

/// The fewest repositories a remote run shows the live board for.
const ONE: usize = 1;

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
    told_with(progress, targets.len(), SEVERAL, err, |told| session.scan_targets(policy, date_findings, targets, told))
}

/// Clone and scan GitHub repositories in a session with a token or none, telling their progress the
/// way the run asks: a terminal shows the live board for one repository too, as main shows it.
pub fn remote_scans_told(session: &ScanSession, policy: &Policy, date_findings: bool, slugs: &[String], token: Option<String>, progress: &RunProgress<'_, '_, '_>, err: &mut dyn Write) -> io::Result<Vec<TargetScan>> {
    told_with(progress, slugs.len(), ONE, err, |told| session.scan_remote(policy, date_findings, slugs, token, told))
}

/// Run a scan of some targets, telling its progress in progress events, on the live board a terminal
/// shows for a run of enough targets, beside a spinner for a sole one, or in a plain line for each target that finishes.
fn told_with(progress: &RunProgress<'_, '_, '_>, count: usize, board_from: usize, err: &mut dyn Write, scan: impl FnOnce(&mut dyn ScanProgress) -> Vec<TargetScan>) -> io::Result<Vec<TargetScan>> {
    if progress.events.enabled() {
        let mut told = EventLines::new(progress.events, progress.pace);
        return Ok(scan(&mut told));
    }
    if progress.live && count >= board_from {
        let environment = progress.environment.clone();
        let board = SweepBoard::new(SCANNING, count, Box::new(move || columns(&environment)), progress.colour);
        let mut told = BoardLines::new(&board);
        return Ok(board.drawn_while(&mut progress.stream.writer(), || scan(&mut told)));
    }
    if progress.live && count == 1 {
        let label = SpinnerLabel::new(&format!("{SCANNING}\u{2026}"));
        let mut told = SpinnerLine::new(&label, columns(progress.environment));
        return Ok(show_labelled_spinner_while(&label, &mut progress.stream.writer(), true, || scan(&mut told)));
    }
    let mut told = PlainLines::new(err);
    let scans = scan(&mut told);
    told.unwritten().map_or(Ok(scans), Err)
}
