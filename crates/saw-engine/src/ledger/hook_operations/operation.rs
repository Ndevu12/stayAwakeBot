//! Names the git operation a hook runs for, as main names it: the git process above the hook, and
//! the event with what it was given.

use sha2::{Digest, Sha256};

use saw_platform::processes::started;
use saw_platform::programs::process_id;
use saw_utils::encodings::hex::lower_hex;

const GIT_PROGRAMS: [&str; 2] = ["git", "git.exe"];
const ANCESTORS_TO_GIT: usize = 8;

/// Name the git process this hook runs under by its id and start time, None when no git process is
/// found above it.
pub fn git_command() -> Option<String> {
    process_above(|name| GIT_PROGRAMS.contains(&name)).map(|(pid, started)| format!("{pid}:{started}"))
}

/// Tell when the git process this hook runs under started, one of git's own `git-` programs too, in nanoseconds after the epoch.
pub fn git_started() -> Option<i128> {
    process_above(names_git).map(|(_, started)| started)
}

/// Tell whether a process's short name is git's, or that of a program git keeps under its own name, as `git-checkout`.
pub fn names_git(name: &str) -> bool {
    GIT_PROGRAMS.contains(&name) || name.starts_with("git-")
}

fn process_above(is_wanted: impl Fn(&str) -> bool) -> Option<(u32, i128)> {
    let mut pid = process_id();
    for _ in 0..ANCESTORS_TO_GIT {
        let start = started(pid)?;
        if is_wanted(&start.name) {
            return Some((pid, start.at_ns));
        }
        if start.ppid <= 1 {
            return None;
        }
        pid = start.ppid;
    }
    None
}

/// Name one hook event of a git command: the commit and policy, the event, its arguments and what
/// git gave it to read, and the git command.
pub fn operation_key(commit_and_policy: &str, event: &str, args: &[String], given: &str, command: &str) -> String {
    let called: Vec<&str> = std::iter::once(event).chain(args.iter().map(String::as_str)).chain(["\u{1}", given]).collect();
    let digest: String = lower_hex(&Sha256::digest(called.join("\0").as_bytes())[..8]);
    format!("{commit_and_policy}:{digest}:{command}")
}

/// Name the one run of a git program that called this hook for an operation, one of git's own `git-` programs too.
pub fn one_run_of(operation: &str) -> Option<String> {
    process_above(names_git).map(|(pid, started)| format!("{operation}:run {pid}:{started}"))
}

/// Read the time now in seconds after the epoch.
pub fn seconds_now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0.0, |since| since.as_secs_f64())
}
