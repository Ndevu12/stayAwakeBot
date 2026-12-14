//! Telling a hook script saw installs: whether a script claims to be saw's, and whether it is exactly
//! one saw or an earlier saw wrote, for any `saw` executable and config.

use std::sync::LazyLock;

use saw_utils::patterns::{Pattern, PatternError, escape};

use super::writing::{parts, writers};
use super::{EVENTS, MARKER};

const QUOTED: &str = r#"(?:[\w@%+=:,./-]{1,1024}|'(?:[^'\n]|'\"'\"'){0,1024}')"#;
const EVENT_SLOT: &str = "SAWEVENTSLOT";
const SAW_SLOT: &str = "SAWPROGRAMSLOT";

static HEADER: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| {
    let events: Vec<String> = EVENTS.iter().map(|event| escape(event)).collect();
    Pattern::new(&format!(r"(?m)^# {} \((?:{})\)", escape(MARKER), events.join("|")))
});

static SCRIPTS: LazyLock<Result<Vec<Pattern>, PatternError>> = LazyLock::new(|| {
    EVENTS
        .iter()
        .flat_map(|event| writers(event).iter().map(move |writer| (event, writer)))
        .map(|(event, writer)| {
            let script = escape(&writer.write(&parts(EVENT_SLOT, SAW_SLOT, None)));
            let saw_command =
                format!("(?P<command>(?P<saw>{QUOTED}) hook run(?P<cfg>(?: --config {QUOTED})?) (?P=event))");
            let script = script.replacen(&escape(&format!("{SAW_SLOT} hook run {EVENT_SLOT}")), &saw_command, 1);
            let script = script.replacen(EVENT_SLOT, &format!("(?P<event>{})", escape(event)), 1);
            Pattern::new(&format!(r"(?:{})\Z", script.replace(EVENT_SLOT, "(?P=event)")))
        })
        .collect()
});

/// Tell whether a script carries the header line of a hook saw installs. Takes the script. Returns the
/// answer, or why the search stopped.
pub fn claims_to_be_saws(script: &str) -> Result<bool, PatternError> {
    HEADER.as_ref().map_err(Clone::clone)?.is_match(script)
}

/// Tell whether a script is exactly a hook script saw or an earlier saw installs, unmodified. Takes the
/// script. Returns the answer, or why the search stopped.
pub fn is_exactly_saws(script: &str) -> Result<bool, PatternError> {
    for pattern in SCRIPTS.as_ref().map_err(Clone::clone)? {
        if pattern.match_at(script, 0)?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}
