//! Scans the planned targets of a `saw scan` run: a line on standard error once each of several
//! finishes, then the warnings the scans gave, in the order the targets were planned.

use std::io::{self, Write};

use saw_engine::planner::PlannedTarget;
use saw_engine::policy::Policy;
use saw_engine::scan::{ScanSession, TargetScan};
use saw_model::scan_report::ScanResult;
use saw_present::scan_output::target_line::{finished_target_line, stopped_target_line};

/// Scan the planned targets, writing each line and warning to the error stream, and give each
/// target's result in the targets' order.
pub(super) fn scanned_targets(session: &ScanSession, policy: &Policy, date_findings: bool, targets: &[PlannedTarget], err: &mut dyn Write) -> io::Result<Vec<ScanResult>> {
    let (total, mut done, mut unwritten) = (targets.len(), 0, None);
    let scans = session.scan_targets(policy, date_findings, targets, |scan| {
        done += 1;
        if total > 1 && unwritten.is_none() {
            unwritten = writeln!(err, "{}", target_line(done, total, scan)).err();
        }
    });
    if let Some(error) = unwritten {
        return Err(error);
    }
    for warning in scans.iter().flat_map(|scan| scan.warnings.iter().cloned()).chain(session.warnings()) {
        writeln!(err, "{warning}")?;
    }
    Ok(scans.into_iter().map(|scan| scan.result).collect())
}

/// Write the line for a finished target, from its place and its scan.
fn target_line(done: usize, total: usize, scan: &TargetScan) -> String {
    match &scan.stopped {
        Some(why) => stopped_target_line(done, total, &scan.result.target, why),
        None => finished_target_line(done, total, &scan.result),
    }
}
