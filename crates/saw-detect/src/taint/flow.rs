//! The primitives the dropper analysis is built from: the decode call, a decode nested in a command,
//! module or worker, a baked encoded blob, and a decoded variable that reaches such a sink in scope.

use std::sync::LazyLock;

use saw_utils::patterns::{Pattern, PatternError, escape};

use super::rebinding::{name_rebound, scope_closed};
use super::scrub::scrubbed;
use super::text_places::{after_chars, name_alternation};
use super::vocabulary::{CP_RUNNERS, DECODE_CALLS};
use crate::source_text::shannon;
use saw_utils::patterns::{Compiled, compiled};

/// A decode call as it appears in source, through its opening parenthesis.
pub(crate) static DECODE: LazyLock<String> = LazyLock::new(|| name_alternation(&DECODE_CALLS) + r"\s*\(");
/// The child-process runners but a bare `exec`, which a regular expression's `exec` would collide with.
pub(crate) static RUNNERS_BUT_EXEC: LazyLock<String> =
    LazyLock::new(|| name_alternation(&CP_RUNNERS.into_iter().filter(|name| *name != "exec").collect::<Vec<_>>()));

static DECODE_INTO_EXEC: Compiled = LazyLock::new(|| {
    let decode = DECODE.as_str();
    Pattern::ignoring_case(
        &[r"\b(?:execSync|execFileSync|execFile|spawnSync|spawn|fork)\s*\(\s*", decode, r"|\bimport\s*\(\s*", decode, r"|\bnew\s+Worker\s*\(\s*", decode].concat(),
    )
});
static B64_BLOB: Compiled = LazyLock::new(|| Pattern::new(r"[A-Za-z0-9+/]{120,}={0,2}"));
static HEX_BLOB: Compiled = LazyLock::new(|| Pattern::new(r"(?<![0-9a-fA-Fx])[0-9a-fA-F]{200,}(?![0-9a-fA-F])"));
static DECODE_TO_VAR: Compiled = LazyLock::new(|| Pattern::new(&(r"(?:(?:const|let|var)\s+)?(?<![.\w$])([A-Za-z_$][\w$]*)\s*=(?!=)\s*".to_string() + &DECODE)));

const B64_BLOB_MIN_ENTROPY: f64 = 4.5;
const HEX_BLOB_MIN_ENTROPY: f64 = 3.5;
const INDIRECT_SINK_WINDOW: usize = 300;
/// The most decode assignments looked at, so a hostile file cannot make the walk long.
pub(crate) const MAX_DECODE_VARS: usize = 50;
/// Main writes this \s*(?:\.\s*[\w$]+\s*\([^)]*\))*\s*[,)]; taking the second run of spaces only
/// after a call tries the same ends in the same order without the square of the spaces.
const DECODED_ARG_TAIL: &str = r"\s*(?:(?:\.\s*[\w$]+\s*\([^)]*\))+\s*)?[,)]";

/// Tell whether a decode is nested straight into a command runner, a dynamic import or a worker.
/// Takes the source. Returns the answer, or why a search stopped.
pub fn decode_nested_in_exec(source: &str) -> Result<bool, PatternError> {
    compiled(&DECODE_INTO_EXEC)?.is_match(source)
}

/// Tell whether source carries a baked base64 or hex blob random enough to be a payload. Never a
/// verdict alone: it corroborates a decoded variable that is run. Takes the source. Returns the
/// answer, or why a search stopped.
pub fn has_encoded_payload(source: &str) -> Result<bool, PatternError> {
    for blob in compiled(&B64_BLOB)?.matches_from(source, 0) {
        if shannon(blob?.as_str()) >= B64_BLOB_MIN_ENTROPY {
            return Ok(true);
        }
    }
    for blob in compiled(&HEX_BLOB)?.matches_from(source, 0) {
        if shannon(blob?.as_str()) >= HEX_BLOB_MIN_ENTROPY {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Name the variables assigned a decode, at most the first fifty assignments. Takes the source
/// with its comments and strings blanked. Returns the names, or why a search stopped.
pub(crate) fn decode_variable_names(view: &str) -> Result<Vec<String>, PatternError> {
    let mut names = Vec::new();
    for assignment in compiled(&DECODE_TO_VAR)?.matches_from(view, 0).take(MAX_DECODE_VARS) {
        let assignment = assignment?;
        let name = assignment.group(1).unwrap_or_default().to_string();
        if !names.contains(&name) {
            names.push(name);
        }
    }
    Ok(names)
}

/// Build the pattern of a sink whose first argument is a variable, used bare or through a method
/// call. Takes the variable's name, escaped. Returns the pattern, or why it does not compile.
fn sink_taking(escaped_name: &str) -> Result<Pattern, PatternError> {
    Pattern::new(
        &[
            RUNNERS_BUT_EXEC.as_str(),
            r"\s*\(\s*",
            escaped_name,
            DECODED_ARG_TAIL,
            r"|(?<![.\w$])import\s*\(\s*",
            escaped_name,
            DECODED_ARG_TAIL,
            r"|\bnew\s+Worker\s*\(\s*",
            escaped_name,
            DECODED_ARG_TAIL,
        ]
        .concat(),
    )
}

/// Tell whether a variable assigned a decode reaches, within a short window and without leaving its
/// scope, a command runner, dynamic import or worker as its first argument. The name must not be
/// bound again in between, and its block must not have closed. Takes the source. Returns the
/// answer, or why a search stopped.
pub fn decoded_variable_reaches_exec(source: &str) -> Result<bool, PatternError> {
    let view = scrubbed(source, true);
    for assignment in compiled(&DECODE_TO_VAR)?.matches_from(&view, 0).take(MAX_DECODE_VARS) {
        let assignment = assignment?;
        let name = escape(assignment.group(1).unwrap_or_default());
        let window = &view[assignment.end()..after_chars(&view, assignment.end(), INDIRECT_SINK_WINDOW)];
        for sink in sink_taking(&name)?.matches_from(window, 0) {
            let gap = &window[..sink?.start()];
            if name_rebound(gap, &name)? {
                continue;
            }
            if !scope_closed(gap) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
