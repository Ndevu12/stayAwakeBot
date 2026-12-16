//! Scans the planned targets of a `saw scan` run, telling their progress the way the run asks, then
//! writes the warnings the scans gave, in the order the targets were planned.

use std::io::{self, Write};

use saw_engine::planner::PlannedTarget;
use saw_engine::policy::Policy;
use saw_engine::scan::ScanSession;
use saw_model::scan_report::ScanResult;

use super::progress::{RunProgress, scans_told};

/// Scan the planned targets, telling their progress and writing each warning to the error stream,
/// and give each target's result in the targets' order.
pub(super) fn scanned_targets(session: &ScanSession, policy: &Policy, date_findings: bool, targets: &[PlannedTarget], progress: &RunProgress<'_, '_, '_>, err: &mut dyn Write) -> io::Result<Vec<ScanResult>> {
    let scans = scans_told(session, policy, date_findings, targets, progress, err)?;
    for warning in scans.iter().flat_map(|scan| scan.warnings.iter().cloned()).chain(session.warnings()) {
        writeln!(err, "{warning}")?;
    }
    Ok(scans.into_iter().map(|scan| scan.result).collect())
}
