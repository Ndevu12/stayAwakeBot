//! The line standard error shows as each target of a scan of several finishes, as main's plain sweep
//! progress writes it.

use saw_model::scan_report::ScanResult;
use saw_ui::live_output::finished_line;

/// The tag the error tag is written with.
const ERROR: &str = "ERROR";

/// Write the line for a finished target: its place, its verdict, its name and its findings. Takes
/// how many targets are done, how many there are and the result. Returns the line.
pub fn finished_target_line(done: usize, total: usize, result: &ScanResult) -> String {
    finished_line(done, total, &verdict_tag(result), &result.target.as_replaced_str(), &findings_detail(result))
}

/// Write the line for a target whose scan stopped: its place, the error tag, its name and why it
/// stopped.
pub fn stopped_target_line(done: usize, total: usize, target: &str, why: &str) -> String {
    finished_line(done, total, &stopped_tag(), target, why)
}

/// Write a finished target's tag: its verdict, bracketed and padded.
pub fn verdict_tag(result: &ScanResult) -> String {
    let verdict = if result.infected() {
        "INFECTED"
    } else if result.suspicious() {
        "SUSPECT"
    } else if result.has_error() {
        ERROR
    } else if result.residue() {
        "RESIDUE"
    } else {
        "clean"
    };
    format!("[{verdict:<8}]")
}

/// Write the tag of a target whose scan stopped.
pub fn stopped_tag() -> String {
    format!("[{ERROR:<8}]")
}

/// Write the detail a finished target's line gives: how many findings it has.
pub fn findings_detail(result: &ScanResult) -> String {
    format!("{} findings", result.findings.len())
}
