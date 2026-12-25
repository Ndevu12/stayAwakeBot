//! Runs the content-shape engines over an entry: a fetch or decode run by a shell, code run from a
//! scratch folder, a name its path contradicts, an altered saw hook, a dropper, a wipe, and a short
//! poll interval as corroboration.

use std::path::Path;
use std::sync::LazyLock;

use saw_detect::matchers::command_shape::FETCH_OR_DECODE_THEN_RUN;
use saw_detect::taint::destructive::detect_destructive;
use saw_detect::taint::dropper::detect_dropper;
use saw_platform::files::Disk;
use saw_utils::characters::decimal_value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::numbers::int_from_text;
use saw_utils::patterns::{step_budget, Anchor, Pattern, PatternError};
use saw_utils::posix_paths::{code_points, normalised};

use super::super::super::models::SCRATCH_ROOTS;
use super::super::entry::{AutorunEntry, GIT_HOOK};
use super::payload::{contradicts_its_name, payload_path, referenced_text, shell_context_text};
use saw_utils::patterns::compiled;
use super::{ContentJudges, ContentSignal};

const SCRATCH: &str = "(?:/tmp/|/var/tmp/|/private/tmp/|/dev/shm/)";
const EXEC_COMMAND: &str = r"(?:(?:sh|bash|zsh|dash|ksh)|(?:python[23]?|perl|ruby|node|php)|source)";
const EXEC_WRAP: &str = r"(?:env|sudo|nohup|nice|setsid|exec|command|stdbuf|time)";

static FETCH_PIPE_EXEC: LazyLock<Result<Pattern, PatternError>> =
    LazyLock::new(|| Pattern::ignoring_case(&format!(r#"{FETCH_OR_DECODE_THEN_RUN}|(?:^|[;&|]|\s){EXEC_COMMAND}\b\s+["']?{SCRATCH}"#)));
static SCRATCH_EXEC: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| {
    Pattern::ignoring_case(&format!(
        r#"(?:^|[;&|])\s*\.\s+["']?{SCRATCH}|(?:^|[;&`]|(?<!>)\||&&|\|\||\$\()\s*(?:{EXEC_WRAP}\s+){{0,4}}(?:\w+=\S*\s+){{0,6}}["']?{SCRATCH}"#
    ))
});
static SYSTEMD_SPAN: LazyLock<Result<Pattern, PatternError>> =
    LazyLock::new(|| Pattern::new(r"\s*(\d+)\s*(s|sec|secs|seconds|min|minutes|m|h|hours?)?\s*"));

const FETCH_REASON: &str = "fetch/decode-to-shell command";
const SCRATCH_REASON: &str = "runs code from a world-writable scratch directory";
const DROPPER_REASON: &str = "decode→execute dropper";
const WIPE_REASON: &str = "dead-man self-destruct ($HOME wipe on an auth/token condition)";
/// The reason a hook claiming to be saw's has been changed.
pub const SAW_HOOK_ALTERED: &str = "claims to be a hook saw installed but has been modified";
/// The reason a hook sits in saw's managed folder without being saw's.
pub const SAW_HOOK_FOREIGN: &str = "sits in the directory saw manages and is not a hook saw installed";

/// Run the content-shape engines on an entry's command line and body, and on its payload's text when
/// asked. Takes the entry, whether to read the payload, and the judges for saw's hooks, Windows
/// command shapes and the disk. Returns the signal, or why a search stopped.
pub fn content_signal(entry: &AutorunEntry, read_referenced: bool, judges: &ContentJudges<'_>) -> Result<ContentSignal, PatternError> {
    let mut text = entry.shape_text();
    let referenced = if read_referenced { referenced_text(entry, judges.disk) } else { String::new() };
    if !referenced.is_empty() {
        text = format!("{text}\n{referenced}");
    }
    let lines = shell_context_text(entry, &referenced)?;
    let mut signal = ContentSignal::default();
    if compiled(&FETCH_PIPE_EXEC)?.is_match(&format!("{text}\n{}", lines.join("\n")))? {
        signal.decisive(FETCH_REASON);
    }
    if payload_path(entry).is_some_and(|payload| !payload.is_empty() && under_scratch(&payload, judges.disk)) {
        signal.decisive(SCRATCH_REASON);
    }
    if let Some(masquerade) = contradicts_its_name(entry, judges.disk) {
        signal.decisive(&masquerade);
    } else if lines.iter().try_fold(false, |found, line| Ok::<bool, PatternError>(found || compiled(&SCRATCH_EXEC)?.is_match(line)?))? {
        signal.decisive(SCRATCH_REASON);
    }
    if entry.location == GIT_HOOK && !judges.saw_hooks.is_pristine(&entry.script) {
        if judges.saw_hooks.claims_ours(&entry.script) {
            signal.decisive(SAW_HOOK_ALTERED);
        } else if judges.saw_hooks.in_managed_dir(&entry.path) {
            signal.decisive(SAW_HOOK_FOREIGN);
        }
    }
    for shape in (judges.windows_shapes)(entry)? {
        signal.decisive(&shape);
    }
    if detect_dropper(&text)?.is_some() {
        signal.decisive(DROPPER_REASON);
    }
    if detect_destructive(&text)?.is_some() {
        signal.decisive(WIPE_REASON);
    }
    if !entry.shared.is_empty() {
        for reason in shared_reasons(&entry.shared)? {
            if !signal.reasons.iter().any(|known| known == reason) {
                signal.reasons.push(reason.to_string());
            }
            signal.hit = true;
        }
    }
    if let Some(seconds) = poll_seconds(&entry.persistence)?.filter(|seconds| (1..=300).contains(seconds)) {
        signal.reasons.push(format!("short poll interval ({seconds}s)"));
    }
    Ok(signal)
}

/// List the decisive reasons the raw content-shape engines find in a shared text. Takes the text.
/// Returns the reasons, or why a search stopped.
fn shared_reasons(text: &str) -> Result<Vec<&'static str>, PatternError> {
    let mut reasons = Vec::new();
    if compiled(&FETCH_PIPE_EXEC)?.is_match(text)? {
        reasons.push(FETCH_REASON);
    }
    if detect_dropper(text)?.is_some() {
        reasons.push(DROPPER_REASON);
    }
    if detect_destructive(text)?.is_some() {
        reasons.push(WIPE_REASON);
    }
    Ok(reasons)
}

/// Tell whether a path, read as written with `~` expanded and normalised, is a scratch folder or
/// under one. Takes the path and the disk. Returns the answer.
pub fn under_scratch(path: &str, disk: &dyn Disk) -> bool {
    let written: String = normalised(&code_points(&disk.expand_user(Path::new(path)).to_string_lossy())).into_iter().filter_map(char::from_u32).collect();
    SCRATCH_ROOTS.iter().any(|root| written == *root || written.strip_prefix(root).is_some_and(|rest| rest.starts_with('/')))
}

/// Read a daemon's poll period from its persistence tags: a launch agent's `poll-interval=Ns` or a
/// systemd timer's `OnUnitActiveSec`. Takes the tags. Returns the seconds, None without a timer or
/// for a value that does not read or does not fit.
pub fn poll_seconds(persistence: &[SurrogateText]) -> Result<Option<i64>, PatternError> {
    for tag in persistence.iter().map(SurrogateText::with_surrogates_replaced) {
        if let Some(value) = tag.strip_prefix("poll-interval=") {
            let digits = value.trim_end_matches('s');
            return Ok(int_from_text(if digits.is_empty() { "0" } else { digits }, 10).ok().and_then(|number| number.to_i64()));
        }
        if let Some(span) = tag.strip_prefix("timer:OnUnitActiveSec=") {
            return systemd_seconds(span);
        }
    }
    Ok(None)
}

/// Read a simple systemd time span (`60`, `30s`, `5min`, `1h`) as seconds. Takes the span. Returns
/// the seconds, or None for a span it does not read.
fn systemd_seconds(span: &str) -> Result<Option<i64>, PatternError> {
    let Some(found) = compiled(&SYSTEMD_SPAN)?.run(span, 0, Anchor::FullMatch, step_budget(span))?.found else { return Ok(None) };
    let digits: Option<i64> = found.group(1).unwrap_or_default().chars().try_fold(0i64, |sum, ch| {
        sum.checked_mul(10).and_then(|sum| sum.checked_add(i64::from(decimal_value(ch)?)))
    });
    let unit = found.group(2).unwrap_or("s");
    let multiplier = if unit.starts_with('m') { 60 } else if unit.starts_with('h') { 3600 } else { 1 };
    Ok(digits.and_then(|number| number.checked_mul(multiplier)))
}
