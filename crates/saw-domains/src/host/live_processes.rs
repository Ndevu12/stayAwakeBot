//! Reports the code a running process was handed. Read-only: nothing here signals, stops or ends
//! a process.

use saw_platform::processes::{Process, Snapshot};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::invocation::resolve_invocation;

pub use super::live_code::{LiveCode, LiveCodeFindings, NotGraded, fingerprint};
use super::models::{HygieneIssue, PROCESSES_NOT_READABLE_ID, WIPER_NOTE};
use super::outcome::CheckStopped;

/// The most process ids the finding names before it counts the rest.
const PIDS_SHOWN: usize = 8;

/// State what the process table did not yield. Takes the snapshot. Returns the note.
pub fn live_process_scope_note(snapshot: &Snapshot) -> String {
    snapshot.scope_note()
}

/// Grade the code running processes were handed. Takes the snapshot and the finder that picks the
/// processes holding code with no file behind it. Returns the findings: one when process arguments
/// cannot be read here, else one for every process found and one for every process whose code could
/// not be graded, or none. Returns instead what stopped the whole finder.
pub fn check_live_processes(
    snapshot: &Snapshot,
    find_live_code: impl FnOnce(&Snapshot) -> Result<LiveCodeFindings, CheckStopped>,
) -> Result<Vec<HygieneIssue>, CheckStopped> {
    if !snapshot.supported || snapshot.processes.is_empty() {
        return Ok(vec![HygieneIssue::new(
            PROCESSES_NOT_READABLE_ID,
            "unknown",
            "Running processes were not examined",
            "Process arguments cannot be read here, so no running process was examined and no result covers one.",
            format!("Inspect what is running yourself, and rotate credentials LAST — {WIPER_NOTE}."),
        )]);
    }
    let findings = find_live_code(snapshot)?;
    let mut issues = Vec::new();
    if let Some(first) = findings.found.first() {
        let place = pids_named(findings.found.iter().map(|live| live.process.pid));
        let title = if findings.found.len() == 1 {
            "A running process is executing code that is not on disk".to_string()
        } else {
            format!("{} running processes are executing code that is not on disk", findings.found.len())
        };
        let short = fingerprint(&first.code);
        let identified = if short.is_empty() { String::new() } else { format!(", fingerprint {short}") };
        issues.push(HygieneIssue::new(
            "live-obfuscated-process",
            "warning",
            &title,
            format!("pid {place}{}: {}{identified}.", program_named(&first.process, first.short_name.as_deref()), first.reason),
            format!("Rotate credentials LAST — {WIPER_NOTE}."),
        ));
    }
    if let Some(first) = findings.not_graded.first() {
        let place = pids_named(findings.not_graded.iter().map(|ungraded| ungraded.process.pid));
        let (title, covered) = if findings.not_graded.len() == 1 {
            ("A running process was not examined".to_string(), "that process")
        } else {
            (format!("{} running processes were not examined", findings.not_graded.len()), "those processes")
        };
        issues.push(HygieneIssue::new(
            PROCESSES_NOT_READABLE_ID,
            "unknown",
            &title,
            format!(
                "pid {place}{}: {}: {}. No result covers {covered}.",
                program_named(&first.process, None),
                first.stopped.kind,
                first.stopped.message
            ),
            format!("Inspect what is running yourself, and rotate credentials LAST — {WIPER_NOTE}."),
        ));
    }
    Ok(issues)
}

/// Name process ids in order, up to the most a finding names. Takes the ids. Returns the text.
fn pids_named(pids: impl Iterator<Item = u32>) -> String {
    let mut pids: Vec<u32> = pids.collect();
    pids.sort_unstable();
    let mut place = pids.iter().take(PIDS_SHOWN).map(u32::to_string).collect::<Vec<_>>().join(", ");
    if pids.len() > PIDS_SHOWN {
        place.push_str(&format!(", and {} more", pids.len() - PIDS_SHOWN));
    }
    place
}

/// Name what a process runs, in the form the finding shows after its pids. Takes the process and
/// the short name the system gives what it runs. Returns the name in parentheses after a space, or
/// nothing for a process with no arguments and no name.
fn program_named(process: &Process, short_name: Option<&str>) -> String {
    if process.argv.is_empty() {
        return short_name.map_or_else(String::new, |name| format!(" ({name})"));
    }
    let argv: Vec<SurrogateText> = process.argv.iter().map(|arg| SurrogateText::from(arg.as_str())).collect();
    match resolve_invocation(&argv).interpreter {
        Some(interpreter) if !interpreter.code_points().is_empty() => format!(" ({})", interpreter.with_surrogates_replaced()),
        _ => format!(" ({})", process.program().unwrap_or_default()),
    }
}
