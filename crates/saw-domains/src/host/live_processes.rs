//! Reports the code a running process was handed. Read-only: nothing here signals, stops or ends
//! a process.

use saw_platform::processes::{Process, Snapshot};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::invocation::resolve_invocation;

pub use super::live_code::{LiveCode, fingerprint};
use super::models::{HygieneIssue, PROCESSES_NOT_READABLE_ID, WIPER_NOTE};
use super::outcome::CheckStopped;

/// The most process ids the finding names before it counts the rest.
const PIDS_SHOWN: usize = 8;

/// State what the process table did not yield. Takes the snapshot. Returns the note.
pub fn live_process_scope_note(snapshot: &Snapshot) -> String {
    snapshot.scope_note()
}

/// Grade the code running processes were handed. Takes the snapshot and the finder that picks the
/// processes holding code with no file behind it. Returns the findings, one when process arguments
/// cannot be read here, one for every process found, or none, or else what stopped the finder.
pub fn check_live_processes(
    snapshot: &Snapshot,
    find_live_code: impl FnOnce(&Snapshot) -> Result<Vec<LiveCode>, CheckStopped>,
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
    let holding = find_live_code(snapshot)?;
    let Some(first) = holding.first() else {
        return Ok(Vec::new());
    };
    let mut pids: Vec<u32> = holding.iter().map(|live| live.process.pid).collect();
    pids.sort_unstable();
    let mut place = pids.iter().take(PIDS_SHOWN).map(u32::to_string).collect::<Vec<_>>().join(", ");
    if pids.len() > PIDS_SHOWN {
        place.push_str(&format!(", and {} more", pids.len() - PIDS_SHOWN));
    }
    let title = if pids.len() == 1 {
        "A running process is executing code that is not on disk".to_string()
    } else {
        format!("{} running processes are executing code that is not on disk", pids.len())
    };
    let short = fingerprint(&first.code);
    let identified = if short.is_empty() { String::new() } else { format!(", fingerprint {short}") };
    Ok(vec![HygieneIssue::new(
        "live-obfuscated-process",
        "warning",
        &title,
        format!("pid {place} ({}): {}{identified}.", running_program(&first.process), first.reason),
        format!("Rotate credentials LAST — {WIPER_NOTE}."),
    )])
}

fn running_program(process: &Process) -> String {
    let argv: Vec<SurrogateText> = process.argv.iter().map(|arg| SurrogateText::from(arg.as_str())).collect();
    match resolve_invocation(&argv).interpreter {
        Some(interpreter) if !interpreter.code_points().is_empty() => interpreter.with_surrogates_replaced(),
        _ => process.program().map_or_else(|| "None".to_string(), str::to_string),
    }
}
