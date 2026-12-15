//! The line standard error shows as each target of a scan of several finishes, as main's plain sweep
//! progress writes it.

use saw_model::scan_report::ScanResult;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::plain;

/// The most characters of a target's name the line shows.
const NAME_LIMIT: usize = 200;

/// Write the line for a finished target: its place, its verdict, its name and its findings. Takes
/// how many targets are done, how many there are and the result. Returns the line.
pub fn finished_target_line(done: usize, total: usize, result: &ScanResult) -> String {
    let tag = if result.infected() {
        "INFECTED"
    } else if result.suspicious() {
        "SUSPECT"
    } else if result.has_error() {
        "ERROR"
    } else {
        "clean"
    };
    let name = plain(&SurrogateText::from(result.target.as_str()), NAME_LIMIT);
    format!("  [{done}/{total}] [{tag:<8}]  {name}  ({} findings)", result.findings.len())
}

/// Write the line for a target whose scan stopped: its place, the error tag, its name and why it
/// stopped.
pub fn stopped_target_line(done: usize, total: usize, target: &str, why: &str) -> String {
    let name = plain(&SurrogateText::from(target), NAME_LIMIT);
    format!("  [{done}/{total}] [{:<8}]  {name}  ({why})", "ERROR")
}
