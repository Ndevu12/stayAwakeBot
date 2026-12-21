//! Cuts a payload hidden behind a concealment seam out of a file, keeping every other byte, and
//! the require shim the worm prepends once nothing uses it.

use std::sync::LazyLock;

use saw_detect::obfuscation::exec_sink::has_exec_sink;
use saw_detect::obfuscation::{AnalysisError, analyze_file};
use saw_utils::patterns::{Pattern, PatternError};
use saw_utils::program_text::{split_lines_keeping_ends, stripped};

use super::loader_fingerprints::{LoaderFingerprints, carries_payload};
use super::payload_lines::{is_concealment, is_packed_line};
use super::recovery_proof::file_extension;

const MIN_CONCEALMENT_SEAM: usize = 16;

static WORM_SHIM: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| {
    Pattern::new(concat!(
        r#"^\s*import\s*\{\s*createRequire\s*\}\s*from\s*['"](?:node:)?module['"]\s*;?[ \t]*\r?\n"#,
        r"(?:[ \t]*\r?\n)*",
        r"[ \t]*const\s+require\s*=\s*createRequire\s*\(\s*import\.meta\.url\s*\)\s*;?[ \t]*\r?\n",
        r"(?:[ \t]*\r?\n)*",
    ))
});

/// The clean prefix to keep when a line hides a confirmed packed payload behind its first long concealment run.
fn concealment_seam<'l>(line: &'l str, fingerprints: &LoaderFingerprints) -> Result<Option<&'l str>, AnalysisError> {
    let characters: Vec<(usize, char)> = line.char_indices().collect();
    let mut at = 0;
    while at < characters.len() {
        if !is_concealment(characters[at].1) {
            at += 1;
            continue;
        }
        let mut end = at;
        while end < characters.len() && is_concealment(characters[end].1) {
            end += 1;
        }
        if end - at >= MIN_CONCEALMENT_SEAM {
            let prefix = &line[..characters[at].0];
            let suffix = characters.get(end).map_or("", |(byte, _)| &line[*byte..]);
            let separable = !stripped(prefix).is_empty() && !carries_payload(prefix, fingerprints)? && is_packed_line(suffix) && fingerprints.fires(suffix)?;
            return Ok(separable.then_some(prefix));
        }
        at = end;
    }
    Ok(None)
}

/// The require shim the worm prepends at the top of a file, with its trailing blank lines.
fn worm_shim_block(text: &str) -> Result<Option<&str>, PatternError> {
    let shim = WORM_SHIM.as_ref().map_err(Clone::clone)?;
    Ok(shim.match_at(text, 0)?.map(|found| &text[..found.end()]))
}

/// Tell whether every character of `part` appears in `whole` in order.
pub fn is_subsequence(part: &str, whole: &str) -> bool {
    let mut rest = whole.chars();
    part.chars().all(|wanted| rest.any(|ch| ch == wanted))
}

/// Tell whether a file hides content behind a concealment seam.
pub fn has_concealment_seam(work: &str, path: &str, fingerprints: &LoaderFingerprints) -> Result<bool, AnalysisError> {
    Ok(seam_strip(work, &file_extension(path), fingerprints)?.is_some())
}

/// The file with every concealment-seam payload cut back to its clean prefix, or None when nothing was cut or the result is not provably clean.
pub fn seam_strip(work: &str, extension: &str, fingerprints: &LoaderFingerprints) -> Result<Option<String>, AnalysisError> {
    let mut changed = false;
    let mut kept = String::with_capacity(work.len());
    for raw in split_lines_keeping_ends(work) {
        let body = raw.trim_end_matches(['\r', '\n']);
        match concealment_seam(body, fingerprints)? {
            Some(prefix) => {
                kept.push_str(prefix);
                kept.push_str(&raw[body.len()..]);
                changed = true;
            }
            None => kept.push_str(raw),
        }
    }
    if !changed {
        return Ok(None);
    }
    if let Some(shim) = worm_shim_block(&kept)? {
        let rest = &kept[shim.len()..];
        if !rest.contains("require") {
            kept = rest.to_string();
        }
    }
    if carries_payload(&kept, fingerprints)? || has_exec_sink(&kept, true)? {
        return Ok(None);
    }
    if analyze_file(&kept, extension, false)?.is_some() || !is_subsequence(&kept, work) {
        return Ok(None);
    }
    Ok(Some(kept))
}
