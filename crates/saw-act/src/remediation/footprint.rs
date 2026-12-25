//! Strips a confirmed footprint from a file's text: a code-loader seam or the lines a git marker
//! names.

use saw_detect::matchers::base::globs_ok;
use saw_detect::obfuscation::AnalysisError;
use saw_detect::signatures::Signature;
use saw_model::finding::{Finding, Remediation};
use saw_utils::patterns::{Pattern, PatternError};
use saw_utils::program_text::{split_lines_keeping_ends, stripped};

use super::loader_fingerprints::{LoaderFingerprints, carries_payload};
use super::recovery_proof::file_extension;
use super::seam::{is_subsequence, seam_strip};

/// The category of a code-loader finding.
pub const CODE_LOADER: &str = "code-loader";
/// The category of a git-marker finding.
pub const GIT_MARKER: &str = "git-marker";
const IGNORE_FILE: &str = ".gitignore";

/// Tells whether text still carries a footprint.
pub type Carries = Box<dyn Fn(&str) -> Result<bool, AnalysisError>>;
/// Strips a footprint from text, None when nothing can be stripped.
pub type Corrector = Box<dyn Fn(&str) -> Result<Option<String>, AnalysisError>>;

/// The path of a wholly foreign file to remove whole, or None when the finding is not one.
pub fn foreign_path(finding: &Finding) -> Option<String> {
    let path = finding.path.with_surrogates_replaced();
    (finding.remediation == Remediation::RemoveFile && !path.is_empty()).then_some(path)
}

/// The compiled git-marker patterns that apply to a path.
pub fn marker_patterns(path: &str, signatures: &[Signature]) -> Result<Vec<Pattern>, PatternError> {
    let mut found = Vec::new();
    for signature in signatures {
        if signature.category() != GIT_MARKER {
            continue;
        }
        let Some(pattern) = signature.pattern()? else { continue };
        if globs_ok(path, signature) {
            found.push(Pattern::ignoring_case_by_line(pattern)?);
        }
    }
    Ok(found)
}

fn matches_any(text: &str, patterns: &[Pattern]) -> Result<bool, PatternError> {
    for pattern in patterns {
        if pattern.is_match(text)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The lines removed from a path along with its markers: a `.gitignore` that ignores itself.
pub fn lines_beside_markers(path: &str) -> &'static [&'static str] {
    let name = path.split('/').rev().find(|part| !part.is_empty() && *part != ".").unwrap_or("");
    if name == IGNORE_FILE { &[".gitignore", "/.gitignore"] } else { &[] }
}

/// The text without its marker lines and the lines beside them, None when nothing can be stripped.
pub fn line_marker_strip(text: &str, patterns: &[Pattern], beside: &[&str]) -> Result<Option<String>, PatternError> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let lines = split_lines_keeping_ends(text);
    let mut any = false;
    let mut kept = String::new();
    for line in lines {
        if matches_any(line, patterns)? {
            any = true;
        } else if !beside.contains(&stripped(line)) {
            kept.push_str(line);
        }
    }
    if !any || matches_any(&kept, patterns)? || !is_subsequence(&kept, text) {
        return Ok(None);
    }
    Ok(Some(kept))
}

/// Tell whether text carries a code-loader payload, from the content signatures alone.
pub fn carries_code_loader(signatures: &[Signature]) -> Result<Carries, PatternError> {
    let fingerprints = LoaderFingerprints::new(signatures)?;
    Ok(Box::new(move |text| carries_payload(text, &fingerprints)))
}

/// Excise a code-loader concealment seam from a path's text.
pub fn code_loader_corrector(path: &str, signatures: &[Signature]) -> Result<Corrector, PatternError> {
    let fingerprints = LoaderFingerprints::new(signatures)?;
    let extension = file_extension(path);
    Ok(Box::new(move |text| seam_strip(text, &extension, &fingerprints)))
}

/// Tell whether text carries this finding's footprint, None when its category is not excised here.
pub fn carries_footprint(finding: &Finding, signatures: &[Signature]) -> Result<Option<Carries>, PatternError> {
    let path = finding.path.with_surrogates_replaced();
    match finding.category.as_str() {
        CODE_LOADER => carries_code_loader(signatures).map(Some),
        GIT_MARKER => {
            let patterns = marker_patterns(&path, signatures)?;
            if patterns.is_empty() {
                return Ok(None);
            }
            Ok(Some(Box::new(move |text| Ok(!text.is_empty() && matches_any(text, &patterns)?))))
        }
        _ => Ok(None),
    }
}

/// The corrector that strips this finding's footprint from a file's text, None when it has none.
pub fn corrector_for(finding: &Finding, signatures: &[Signature]) -> Result<Option<Corrector>, PatternError> {
    let path = finding.path.with_surrogates_replaced();
    match finding.category.as_str() {
        CODE_LOADER => code_loader_corrector(&path, signatures).map(Some),
        GIT_MARKER => {
            let patterns = marker_patterns(&path, signatures)?;
            if patterns.is_empty() {
                return Ok(None);
            }
            let beside = lines_beside_markers(&path);
            Ok(Some(Box::new(move |text| Ok(line_marker_strip(text, &patterns, beside)?))))
        }
        _ => Ok(None),
    }
}
