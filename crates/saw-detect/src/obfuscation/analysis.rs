//! The obfuscation verdicts: of a whole hand-authored file, and of the text a change added, judged
//! against the file before it.

use saw_utils::characters::is_space;
use saw_utils::patterns::PatternError;

use super::AnalysisError;
use super::escape_run::has_escape_run;
use super::exec_sink::{has_exec_sink_beyond_decoding, is_charcode_shuffler};
use crate::lines::split_lines;
use crate::source_text::{dechunked, shannon, without_data_uris};
use crate::taint::{detect_dropper, scrubbed};

const CHARCODE_SHUFFLER: &str = "charcode/byte numeric-array literal (string shuffler)";
const BUILDS_AND_RUNS_CODE: &str = "code that builds and runs other code";
const ESCAPE_PAYLOAD: &str = "dense escape-encoded byte payload (\\xNN/\\uNNNN run)";

/// A line at least this long marks a file as possibly packed.
const OUTLIER_LINE: usize = 400;
/// A line at least this long is dense.
const DENSE_LINE: usize = 220;
/// The share of a file's non-blank characters its dense lines must hold.
const DENSE_CHARS_FRAC: f64 = 0.5;
/// The entropy, in bits per character, at which text reads as random.
pub const ENTROPY_ABS: f64 = 4.3;
/// The most a packed file's characters may be spaces and tabs.
pub const MAX_PROSE_SPACE_FRAC: f64 = 0.07;
const MIN_UNBROKEN_RUN: usize = 200;
/// A changed line at least this long is minified.
const MINIFIED_LINE: usize = 400;
/// The longest line a normally formatted file before the change may have.
const BASELINE_TYPICAL_MAX: usize = 200;
/// How much more random than the file before it the added text must be.
const ENTROPY_DELTA: f64 = 0.8;

fn is_blank(text: &str) -> bool {
    text.chars().all(is_space)
}

fn longest_line(lines: &[&str]) -> usize {
    lines.iter().map(|line| line.chars().count()).max().unwrap_or(0)
}

fn longest_nonspace_run(text: &str) -> usize {
    let (mut best, mut run) = (0, 0);
    for ch in text.chars() {
        run = if is_space(ch) { 0 } else { run + 1 };
        best = best.max(run);
    }
    best
}

/// Judge a whole hand-authored file, line breaks or not. Self-evident constructs decide alone: a
/// character-code array, code that builds and runs code, a dropper, or a dense escape payload.
/// Unless only constructs count, a file whose dense, unbroken, random lines dominate it is packed.
/// Takes the text, its extension, which the verdict does not read, and whether only constructs
/// count. Returns why the file is obfuscated, or None, or why the analysis stopped.
pub fn analyze_file(text: &str, _extension: &str, constructs_only: bool) -> Result<Option<String>, AnalysisError> {
    if is_blank(text) {
        return Ok(None);
    }
    let code = scrubbed(text, false);
    let flat = code.replace(['\n', '\r'], "");
    if is_charcode_shuffler(&flat)? {
        return Ok(Some(CHARCODE_SHUFFLER.to_string()));
    }
    if has_exec_sink_beyond_decoding(&code)? || has_exec_sink_beyond_decoding(&flat)? {
        return Ok(Some(BUILDS_AND_RUNS_CODE.to_string()));
    }
    if let Some(dropper) = detect_dropper(text)? {
        return Ok(Some(dropper.to_string()));
    }
    if let Some(dropper) = detect_dropper(&flat)? {
        return Ok(Some(dropper.to_string()));
    }
    if has_escape_run(&dechunked(&without_data_uris(&flat)?)?)? {
        return Ok(Some(ESCAPE_PAYLOAD.to_string()));
    }
    if constructs_only {
        return Ok(None);
    }
    Ok(packed_content(&without_data_uris(text)?))
}

/// Judge whether a file's text, its data URIs removed, is packed: an outlier line, dense lines that
/// dominate it, high entropy, few spaces and a long unbroken run. Takes the text. Returns the
/// reason, or None.
fn packed_content(body: &str) -> Option<String> {
    let lines = split_lines(body);
    let longest = longest_line(&lines);
    if longest < OUTLIER_LINE {
        return None;
    }
    let nonblank: usize = lines.iter().filter(|line| !is_blank(line)).map(|line| line.chars().count()).sum();
    let dense: usize = lines.iter().map(|line| line.chars().count()).filter(|length| *length >= DENSE_LINE).sum();
    let dense_frac = if nonblank == 0 { 0.0 } else { dense as f64 / nonblank as f64 };
    let entropy = shannon(body);
    let total = body.chars().count();
    let spaces = body.chars().filter(|ch| *ch == ' ' || *ch == '\t').count();
    let space_frac = if total == 0 { 0.0 } else { spaces as f64 / total as f64 };
    let unbroken = longest_nonspace_run(body);
    let packed_shape = space_frac <= MAX_PROSE_SPACE_FRAC && unbroken >= MIN_UNBROKEN_RUN;
    if dense_frac >= DENSE_CHARS_FRAC && entropy >= ENTROPY_ABS && packed_shape {
        let percent = dense_frac * 100.0;
        return Some(format!("packed/minified content ({longest}-char line, {percent:.0}% dense, {entropy:.1} bits/char, {unbroken}-char unbroken run)"));
    }
    None
}

/// Judge the text a change added, against the file before it. Self-evident constructs decide alone;
/// otherwise a minified, random hunk added to a normally formatted, less random file is obfuscated.
/// Takes the added text and the file before the change, empty for a new file. Returns why the hunk
/// is obfuscated, or None, or why a search stopped.
pub fn analyze_delta(introduced: &str, baseline: &str) -> Result<Option<String>, PatternError> {
    if is_blank(introduced) {
        return Ok(None);
    }
    if is_charcode_shuffler(introduced)? {
        return Ok(Some(CHARCODE_SHUFFLER.to_string()));
    }
    if has_exec_sink_beyond_decoding(introduced)? {
        return Ok(Some(BUILDS_AND_RUNS_CODE.to_string()));
    }
    if let Some(dropper) = detect_dropper(introduced)? {
        return Ok(Some(dropper.to_string()));
    }
    let introduced_lines = split_lines(introduced);
    let longest = if introduced_lines.is_empty() { introduced.chars().count() } else { longest_line(&introduced_lines) };
    let baseline_typical = longest_line(&split_lines(baseline));
    let minified_spike = longest >= MINIFIED_LINE && baseline_typical <= BASELINE_TYPICAL_MAX;
    let entropy = shannon(introduced);
    let baseline_entropy = if is_blank(baseline) { 0.0 } else { shannon(baseline) };
    let entropy_spike = entropy >= ENTROPY_ABS && (baseline_entropy == 0.0 || entropy - baseline_entropy >= ENTROPY_DELTA);
    if minified_spike && entropy_spike {
        return Ok(Some(format!("minified+high-entropy hunk ({longest}-char line, {entropy:.1} bits/char vs baseline {baseline_entropy:.1})")));
    }
    Ok(None)
}
