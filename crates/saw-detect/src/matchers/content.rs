//! Matches signature patterns over the text of each file.

use std::sync::LazyLock;

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateStr;

use crate::matchers::base::{evidence, globs_ok};
use crate::matchers::{MatchedFinding, Matcher, MatcherError, Target, finding_of};
use saw_utils::patterns::{Found, Pattern, PatternError};
use crate::signatures::Signature;

const CORROBORATION_RADIUS: usize = 2_000;

static PYTHON_EXEC_SINK: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| {
    Pattern::ignoring_case(concat!(
        r"(?:\b(?:subprocess\s*\.\s*(?:run|call|check_output|check_call|Popen)",
        r"|os\s*\.\s*(?:system|popen)",
        r"|os\s*\.\s*exec[lv][ep]?e?)",
        r"|(?<![.\w])(?:exec|eval))\s*\(",
    ))
});

/// Answers whether text carries the property a signature's `corroborate` field names.
pub struct Corroborators {
    exec_sink: Box<dyn Fn(SurrogateStr<'_>) -> Result<bool, PatternError> + Send + Sync>,
}

impl Corroborators {
    /// Build the corroborators. Takes the check of whether text runs code beyond decoding it, which
    /// answers or says why its search stopped. Returns them.
    pub fn new(exec_sink: Box<dyn Fn(SurrogateStr<'_>) -> Result<bool, PatternError> + Send + Sync>) -> Corroborators {
        Corroborators { exec_sink }
    }

    /// Tell whether text carries a named property. Takes the name and the text. Returns the answer,
    /// None when the name is not a known property, or why a search stopped.
    pub fn holds(&self, name: &str, text: SurrogateStr<'_>) -> Result<Option<bool>, PatternError> {
        Ok(match name {
            "exec-sink" => Some((self.exec_sink)(text)?),
            "runs-fetched-stage" => Some(self.runs_fetched_stage(text)?),
            _ => None,
        })
    }

    /// Tell whether code runs a fetched stage: an exec sink, or a Python process spawn. Takes the
    /// text. Returns the answer, or why the pattern does not compile or its search stopped.
    fn runs_fetched_stage(&self, window: SurrogateStr<'_>) -> Result<bool, PatternError> {
        Ok((self.exec_sink)(window)? || PYTHON_EXEC_SINK.as_ref().map_err(Clone::clone)?.is_match_text(window)?)
    }
}

/// Tell whether text carries a named property, an unknown name counting as carried. Takes the
/// corroborators, the name and the text. Returns the answer, or why a search stopped.
pub fn corroborated_whole(corroborators: &Corroborators, name: &str, text: SurrogateStr<'_>) -> Result<bool, PatternError> {
    Ok(corroborators.holds(name, text)?.unwrap_or(true))
}

/// Tell whether text near a match carries a named property. Takes the corroborators, the name, the
/// text and the match's byte span. Returns the answer, true for an unknown name, or why a search
/// stopped.
fn corroborated(corroborators: &Corroborators, name: &str, text: &str, start: usize, end: usize) -> Result<bool, PatternError> {
    let before = text[..start].char_indices().rev().nth(CORROBORATION_RADIUS - 1).map_or(0, |(at, _)| at);
    let after = text[end..].char_indices().nth(CORROBORATION_RADIUS).map_or(text.len(), |(at, _)| end + at);
    corroborated_whole(corroborators, name, SurrogateStr::Text(&text[before..after]))
}

/// List the signatures one text carries, matched the way the content scan matches a file. Takes the
/// text, the signatures with their compiled patterns, already held to the file's globs, and the
/// corroborators. Returns each signature that fires with its match, in the order given, or why a
/// search stopped.
pub fn matching_signatures<'s, 't>(
    text: &'t str,
    signatures: &[(&'s Signature, &Pattern)],
    corroborators: &Corroborators,
) -> Result<Vec<(&'s Signature, Found<'t>)>, PatternError> {
    let mut fired = Vec::new();
    let mut lowered: Option<String> = None;
    for (signature, pattern) in signatures {
        let prefilter = match signature.get("prefilter") {
            Some(Value::TextWithSurrogates(_)) => continue,
            _ if signature.is_set_but_not_text("prefilter") => return Err(PatternError::Invalid(format!("the prefilter of {} is not text", signature.id()))),
            _ => signature.non_empty_text("prefilter"),
        };
        if let Some(prefilter) = prefilter {
            let lowered = lowered.get_or_insert_with(|| text.to_lowercase());
            if !lowered.contains(prefilter) {
                continue;
            }
        }
        let Some(found) = pattern.search(text)? else { continue };
        if let Some(needs) = signature.non_empty_text("corroborate")
            && !corroborated(corroborators, needs, text, found.start(), found.end())?
        {
            continue;
        }
        fired.push((*signature, found));
    }
    Ok(fired)
}

/// The matcher of signature patterns over file text.
pub struct ContentMatcher {
    corroborators: Corroborators,
}

impl ContentMatcher {
    /// Build the matcher. Takes the corroborators its signatures may name. Returns the matcher.
    pub fn new(corroborators: Corroborators) -> ContentMatcher {
        ContentMatcher { corroborators }
    }
}

impl Matcher for ContentMatcher {
    fn handles(&self) -> &'static str {
        "content"
    }

    fn partitionable(&self) -> bool {
        true
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        let mut compiled = Vec::new();
        for signature in signatures {
            if let Some(pattern) = signature.pattern()? {
                compiled.push((signature, Pattern::ignoring_case(pattern)?));
            }
        }
        let mut findings = Vec::new();
        for path in target.files() {
            let applicable: Vec<(&Signature, &Pattern)> =
                compiled.iter().filter(|(signature, _)| globs_ok(path.shown(), signature)).map(|(signature, pattern)| (*signature, pattern)).collect();
            if applicable.is_empty() {
                continue;
            }
            let mut fired: Vec<String> = Vec::new();
            for (base_line, text) in target.source_windows(&path) {
                let pending: Vec<(&Signature, &Pattern)> =
                    applicable.iter().filter(|(signature, _)| !fired.contains(&signature.id())).copied().collect();
                for (signature, found) in matching_signatures(&text, &pending, &self.corroborators)? {
                    fired.push(signature.id());
                    let mut finding = finding_of(signature, &path);
                    finding.line = Some(base_line + text[..found.start()].matches('\n').count() as u64 + 1);
                    finding.evidence = Some(evidence(&text, found.start(), found.end()).into());
                    finding.vector = Some(signature.category());
                    findings.push(MatchedFinding { finding, matched_text: Some(found.as_str().to_string()) });
                }
            }
        }
        Ok(findings)
    }
}
