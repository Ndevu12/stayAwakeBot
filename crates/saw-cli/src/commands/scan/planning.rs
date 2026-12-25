//! Finds the targets of a `saw scan` run under a spinner or a progress step, and says what it found:
//! the count a terminal shows, and the folders that could not be read.

use std::io::{self, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::thread;

use saw_engine::planner::LocalPlan;
use saw_engine::scan::LocalRun;
use saw_present::live_output::show_status_while;
use saw_present::progress_events::StepAt;
use saw_present::scan_output::progress_words::{DISCOVERING_TARGETS, targets_found_line, unread_folders_line};
use saw_ui::live_output::Typewriter;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::PatternError;

use super::progress::RunProgress;

/// Plan the targets the patterns name under the run's spinner or its progress step, giving the plan
/// or what a panic while planning carried. Paths named on the line are planned as named.
pub fn planned(run: &LocalRun<'_>, patterns: &[SurrogateText], named_on_the_line: bool, progress: &RunProgress<'_, '_, '_>) -> thread::Result<Result<LocalPlan, PatternError>> {
    let mut spinner_out = progress.stream.writer();
    let plan = || if named_on_the_line { run.plan_named(patterns) } else { run.plan(patterns) };
    catch_unwind(AssertUnwindSafe(|| show_status_while(DISCOVERING_TARGETS, StepAt::default(), progress.events, &mut spinner_out, progress.live, plan)))
}

/// Say what the plan found: how many targets, on a terminal, and how many folders could not be read,
/// on a terminal or in a run that writes progress events.
pub fn say_found(plan: &LocalPlan, progress: &RunProgress<'_, '_, '_>, err: &mut dyn Write) -> io::Result<()> {
    if progress.live {
        Typewriter::new(err, true).line(&targets_found_line(plan.targets.len()))?;
    }
    let unread = plan.unsearched.len();
    if unread == 0 || !(progress.live || progress.events.enabled()) {
        return Ok(());
    }
    let said = unread_folders_line(unread);
    if progress.events.enabled() { writeln!(err, "{said}") } else { Typewriter::new(err, true).line(&said) }
}
