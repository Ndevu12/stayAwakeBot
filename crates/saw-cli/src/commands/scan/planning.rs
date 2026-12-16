//! Finds the targets of a `saw scan` run under a spinner or a progress step, and says what it found:
//! the count a terminal shows, and the folders that could not be read.

use std::io::{self, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::thread;

use saw_engine::planner::LocalPlan;
use saw_engine::scan::LocalRun;
use saw_present::live_output::{Typewriter, show_status_while};
use saw_present::progress_events::StepAt;
use saw_utils::patterns::PatternError;

use super::progress::RunProgress;

/// The words the spinner and the progress step show while the targets are found.
const DISCOVERING: &str = "Discovering targets\u{2026}";

/// Plan the targets the patterns name under the run's spinner or its progress step, giving the plan
/// or what a panic while planning carried.
pub fn planned(run: &LocalRun<'_>, patterns: &[String], progress: &RunProgress<'_, '_, '_>) -> thread::Result<Result<LocalPlan, PatternError>> {
    let mut spinner_out = progress.stream.writer();
    catch_unwind(AssertUnwindSafe(|| show_status_while(DISCOVERING, StepAt::default(), progress.events, &mut spinner_out, progress.live, || run.plan(patterns))))
}

/// Say what the plan found: how many targets, on a terminal, and how many folders could not be read,
/// on a terminal or in a run that writes progress events.
pub fn say_found(plan: &LocalPlan, progress: &RunProgress<'_, '_, '_>, err: &mut dyn Write) -> io::Result<()> {
    if progress.live {
        let found = plan.targets.len();
        Typewriter::new(err, true).line(&format!("Found {found} repositor{} to scan.", if found == 1 { "y" } else { "ies" }))?;
    }
    let unread = plan.unsearched.len();
    if unread == 0 || !(progress.live || progress.events.enabled()) {
        return Ok(());
    }
    let said = format!(
        "{unread} folder{} could not be read, so the scan is not complete. Check their permissions and scan again.",
        if unread == 1 { "" } else { "s" }
    );
    if progress.events.enabled() { writeln!(err, "{said}") } else { Typewriter::new(err, true).line(&said) }
}
