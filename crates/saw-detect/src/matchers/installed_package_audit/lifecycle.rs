//! Checks the install-time scripts an installed package declares against the npm lifecycle
//! signatures that stay confirmed when an installed dependency carries them.

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::{SurrogateText, joined};
use saw_utils::patterns::{Pattern, PatternError};

use crate::dependencies::installed::InstalledPackage;
use crate::matchers::npm_manifest::command_matches;
use crate::signatures::Signature;
use saw_model::finding::Finding;

use super::findings::{located, version_or_unknown};

const SHOWN_COMMAND_CHARACTERS: usize = 80;

/// Compile the npm lifecycle patterns that are confirmed on an installed dependency: its
/// `confidence_when_installed`, else its `confidence`, is not heuristic. Takes every signature.
/// Returns each signature's id with its pattern, in signature order, or why a pattern does not
/// compile.
pub(super) fn confirmed_lifecycle_patterns(signatures: &[Signature]) -> Result<Vec<(String, Pattern)>, PatternError> {
    let mut patterns = Vec::new();
    for signature in signatures {
        if signature.text("matcher") != Some("npm-manifest") {
            continue;
        }
        let grade = signature.get("confidence_when_installed").or_else(|| signature.get("confidence"));
        if matches!(grade, Some(Value::Text(grade)) if grade == "heuristic") {
            continue;
        }
        let Some(pattern) = signature.pattern()? else { continue };
        patterns.push((signature.id(), Pattern::ignoring_case(pattern)?));
    }
    Ok(patterns)
}

/// Report the first install-time script of a package that a confirmed lifecycle pattern matches.
/// Takes the signature, the patterns and the package. Returns the finding, None when no script
/// matches, or why a search stopped.
pub(super) fn lifecycle_hook(signature: &Signature, patterns: &[(String, Pattern)], package: &InstalledPackage) -> Result<Option<Finding>, PatternError> {
    for (key, command) in package.hooks.iter().flatten() {
        for (id, pattern) in patterns {
            if command_matches(pattern, command)? {
                let points = command.code_points();
                let cut = SurrogateText::from_code_points(points[..points.len().min(SHOWN_COMMAND_CHARACTERS)].to_vec());
                let mut finding = located(signature, &package.path);
                finding.evidence = Some(joined([
                    package.name.view(),
                    "@".into(),
                    version_or_unknown(package).view(),
                    format!(" {key}: ").as_str().into(),
                    cut.view(),
                    format!(" (matches {id})").as_str().into(),
                ], ""));
                finding.vector = Some(signature.category());
                return Ok(Some(finding));
            }
        }
    }
    Ok(None)
}
