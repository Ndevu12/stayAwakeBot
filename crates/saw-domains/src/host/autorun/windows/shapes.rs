//! Names the decisive shapes of a Windows start-up command: an encoded or downloaded PowerShell
//! command, a script run through a built-in program, a download through one, code run from a folder
//! any program can write to, or a WMI consumer that runs a script.

use std::sync::LazyLock;

use saw_platform::env::Environment;
use saw_platform::files::Disk;
use saw_utils::pathsafe::is_windows_path;
use saw_utils::patterns::{Pattern, PatternError};

use super::text::stripped;
use crate::host::autorun::entry::{AutorunEntry, WINDOWS_LOCATIONS, WINDOWS_WMI_CONSUMER};
use crate::host::autorun::provenance::{classify_path, PathClass};

type CompiledShape = LazyLock<Result<Pattern, PatternError>>;

const FETCHERS: &str = r"(?:\biwr\b|\birm\b|invoke-webrequest|invoke-restmethod|downloadstring|net\.webclient)";

static ENCODED_POWERSHELL: CompiledShape = LazyLock::new(|| {
    Pattern::ignoring_case(r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s[-/]e(?:nc?|ncodedcommand|ncoded|c)?\s+[A-Za-z0-9+/=]{16,}")
});
static DOWNLOAD_AND_RUN: CompiledShape = LazyLock::new(|| {
    Pattern::ignoring_case(&format!(
        r"(?:\biex\b|invoke-expression)[^\n]*{FETCHERS}|{FETCHERS}[^\n]*(?:\|\s*iex\b|invoke-expression)"
    ))
});
static MSHTA_SCRIPT: CompiledShape =
    LazyLock::new(|| Pattern::ignoring_case(r#"\bmshta(?:\.exe)?\b\s+["']?(?:https?:|javascript:|vbscript:)"#));
static RUNDLL32_SCRIPT: CompiledShape = LazyLock::new(|| Pattern::ignoring_case(r"\brundll32(?:\.exe)?\b[^\n]*javascript:"));
static REGSVR32_REMOTE: CompiledShape =
    LazyLock::new(|| Pattern::ignoring_case(r#"\bregsvr32(?:\.exe)?\b[^\n]*/i:\s*["']?https?:"#));
static CERTUTIL_DOWNLOAD: CompiledShape = LazyLock::new(|| Pattern::ignoring_case(r"\bcertutil(?:\.exe)?\b[^\n]*-urlcache[^\n]*https?:"));
static BITSADMIN_DOWNLOAD: CompiledShape = LazyLock::new(|| Pattern::ignoring_case(r"\bbitsadmin(?:\.exe)?\b[^\n]*/transfer\b"));
static RUNNERS: CompiledShape = LazyLock::new(|| {
    Pattern::ignoring_case(r"(?:^|[\\/])(?:wscript|cscript|mshta|powershell|pwsh|cmd|node|python[0-9.]*|rundll32|regsvr32)(?:\.exe)?$")
});

const SHAPES: [(&CompiledShape, &str); 7] = [
    (&ENCODED_POWERSHELL, "runs an encoded PowerShell command"),
    (&DOWNLOAD_AND_RUN, "downloads code and runs it"),
    (&MSHTA_SCRIPT, "runs a script through mshta"),
    (&RUNDLL32_SCRIPT, "runs a script through rundll32"),
    (&REGSVR32_REMOTE, "loads a script from the internet through regsvr32"),
    (&CERTUTIL_DOWNLOAD, "downloads a file through certutil"),
    (&BITSADMIN_DOWNLOAD, "downloads a file through bitsadmin"),
];

fn compiled(pattern: &'static CompiledShape) -> Result<&'static Pattern, PatternError> {
    pattern.as_ref().map_err(Clone::clone)
}

/// Name the decisive Windows shapes in one entry's command. Takes the entry, the environment and
/// the disk its paths are graded against. Returns the reasons, none for an entry that is not a
/// Windows one, or why a search stopped.
pub fn command_shapes(entry: &AutorunEntry, env: &Environment, disk: &dyn Disk) -> Result<Vec<String>, PatternError> {
    if !WINDOWS_LOCATIONS.contains(&entry.location.as_str()) {
        return Ok(Vec::new());
    }
    let mut parts = vec![entry.argv.join(" ")];
    parts.extend(entry.shell_lines.iter().cloned());
    parts.push(entry.body.clone());
    let text = parts.join("\n");
    let mut reasons: Vec<String> = Vec::new();
    for (pattern, why) in SHAPES {
        if compiled(pattern)?.search(&text)?.is_some() {
            reasons.push(why.to_string());
        }
    }
    if entry.location == WINDOWS_WMI_CONSUMER && !stripped(&entry.script).is_empty() {
        reasons.push("runs a script through a WMI event subscription".to_string());
    }
    let launched_by_runner = match entry.argv.first() {
        Some(program) => compiled(&RUNNERS)?.search(program)?.is_some(),
        None => false,
    };
    let words: &[String] = if launched_by_runner { &entry.argv[1..] } else { &entry.argv[..entry.argv.len().min(1)] };
    for word in words {
        let path = word.trim_matches(['"', '\'']);
        if is_windows_path(path)? && classify_path(path, env, disk)? == PathClass::Untrusted {
            reasons.push("runs code from a folder any program can write to".to_string());
            break;
        }
    }
    let mut unique: Vec<String> = Vec::new();
    for reason in reasons {
        if !unique.contains(&reason) {
            unique.push(reason);
        }
    }
    Ok(unique)
}
