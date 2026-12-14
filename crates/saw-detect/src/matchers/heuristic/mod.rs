//! Matches shapes benign code can share: an oversized line, a file whose bytes are not the format
//! its name claims, and content hidden off-screen.

use std::sync::LazyLock;

use saw_utils::data_value::Value;
use crate::extensions::extension_of;
use crate::lines::split_lines;
use crate::matchers::base::{ContentCheck, build_corroborated_loader_check, globs_ok};
use crate::matchers::content::Corroborators;
use crate::matchers::{FilePath, MatchedFinding, Matcher, MatcherError, Target, finding_of};
use crate::obfuscation::{AUTHORED_OBFUSCATABLE_EXTS, AnalysisError, AnalyzeFile, is_generated_context};
use saw_utils::characters::is_space;
use saw_utils::encodings::surrogate_text::SurrogateStr;

use saw_utils::patterns::{Pattern, PatternError};
use crate::signatures::Signature;
mod magic_bytes;

const DEFAULT_THRESHOLD: i64 = 2000;
const MIN_CONCEALED_CONTENT: usize = 4;

static HIDDEN_WHITESPACE_RUN: LazyLock<Result<Pattern, PatternError>> =
    LazyLock::new(|| Pattern::new(r"(?<![ \t\u00A0])(?P<run>[ \t\u00A0]{120,}+)(?P<hidden>\S.*)$"));
static CONCEALMENT_CHARACTER: LazyLock<Result<Pattern, PatternError>> =
    LazyLock::new(|| Pattern::new("[\u{200b}\u{2060}\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}\u{2066}\u{2067}\u{2068}\u{2069}]"));

fn compiled(pattern: &'static LazyLock<Result<Pattern, PatternError>>) -> Result<&'static Pattern, PatternError> {
    pattern.as_ref().map_err(Clone::clone)
}
fn threshold_of(signature: &Signature) -> i64 {
    match signature.get("threshold") {
        Some(Value::Integer(value)) => *value,
        Some(Value::UnboundedInteger(value)) => if value.is_negative() { i64::MIN } else { i64::MAX },
        Some(Value::Float(value)) => value.trunc() as i64,
        Some(Value::Bool(value)) => i64::from(*value),
        Some(Value::Text(text)) => text.trim_matches(is_space).parse().unwrap_or(DEFAULT_THRESHOLD),
        _ => DEFAULT_THRESHOLD,
    }
}

fn emit(signature: &Signature, path: &FilePath, evidence: String, line: Option<u64>) -> MatchedFinding {
    let mut finding = finding_of(signature, path);
    finding.line = line;
    finding.evidence = Some(evidence.into());
    finding.vector = Some(signature.category());
    finding.composed_evidence = true;
    MatchedFinding { finding, matched_text: None }
}

/// The matcher of oversized lines, mislabelled binaries and hidden content.
pub struct HeuristicMatcher {
    analyze: AnalyzeFile,
    corroborators: Corroborators,
    all_signatures: Vec<Signature>,
}

impl HeuristicMatcher {
    /// Build the matcher. Takes the obfuscation analysis, the corroborators the loader check holds
    /// fingerprints to, and every signature of the database. Returns the matcher.
    pub fn new(analyze: AnalyzeFile, corroborators: Corroborators, all_signatures: Vec<Signature>) -> HeuristicMatcher {
        HeuristicMatcher { analyze, corroborators, all_signatures }
    }

    fn oversized_line(&self, target: &dyn Target, path: &FilePath, signature: &Signature, loader_check: &ContentCheck) -> Result<Option<MatchedFinding>, PatternError> {
        let Some(text) = target.read_text(path) else { return Ok(None) };
        let threshold = threshold_of(signature);
        let long = split_lines(&text).into_iter().enumerate().map(|(index, line)| (index as u64 + 1, line.chars().count())).find(|(_, length)| *length as i64 > threshold);
        let Some((line, length)) = long else { return Ok(None) };
        if is_generated_context(path.shown())? {
            return Ok(None);
        }
        if let Some(hit) = loader_check.check(SurrogateStr::Text(&text), &self.corroborators)? {
            return Ok(Some(emit(signature, path, format!("line {line}: {length} chars; loader fingerprint: {hit}"), Some(line))));
        }
        let ext = extension_of(path.shown());
        if !AUTHORED_OBFUSCATABLE_EXTS.contains(&ext.as_str()) {
            return Ok(None);
        }
        // Where main's analysis raises, main skips this one file here rather than the folder; the
        // obfuscation matcher reads the same file and stops the scan with that error. A pattern
        // that ran past its budget has no answer main lacks, so it stops the scan.
        let verdict = match (self.analyze)(&text, &ext, false) {
            Err(AnalysisError::PastTheLastCodePoint(_)) => None,
            Err(AnalysisError::Pattern(error)) => return Err(error),
            Ok(verdict) => verdict,
        };
        Ok(verdict.map(|reason| emit(signature, path, format!("line {line}: {length} chars; {reason}"), Some(line))))
    }

    fn whitespace_concealment(&self, target: &dyn Target, path: &FilePath, signature: &Signature) -> Result<Option<MatchedFinding>, PatternError> {
        if is_generated_context(path.shown())? {
            return Ok(None);
        }
        let Some(text) = target.read_text(path) else { return Ok(None) };
        let hidden_run = compiled(&HIDDEN_WHITESPACE_RUN)?;
        let concealment = compiled(&CONCEALMENT_CHARACTER)?;
        for (index, line) in split_lines(&text).into_iter().enumerate() {
            let number = index as u64 + 1;
            if let Some(found) = hidden_run.search(line)?
                && found.group(2).unwrap_or_default().trim_matches(is_space).chars().count() >= MIN_CONCEALED_CONTENT
            {
                let run = found.group(1).unwrap_or_default().chars().count();
                return Ok(Some(emit(signature, path, format!("line {number}: {run}-char whitespace run hides content"), Some(number))));
            }
            if let Some(found) = concealment.search(line)?
                && !line.trim_matches(is_space).is_empty()
            {
                let code = found.as_str().chars().next().map_or(0, u32::from);
                return Ok(Some(emit(signature, path, format!("line {number}: zero-width/bidi char U+{code:04X}"), Some(number))));
            }
        }
        Ok(None)
    }
}

impl Matcher for HeuristicMatcher {
    fn handles(&self) -> &'static str {
        "heuristic"
    }

    fn partitionable(&self) -> bool {
        true
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        let kind = |signature: &&Signature| signature.get("kind").map(Value::display_text);
        let long_line = signatures.iter().find(|signature| kind(signature).as_deref() == Some("long-line"));
        let masquerade: Vec<&Signature> = signatures.iter().filter(|signature| kind(signature).as_deref() == Some("magic-byte-masquerade")).collect();
        let svg_image = signatures.iter().find(|signature| kind(signature).as_deref() == Some("svg-under-an-image-name"));
        let concealment = signatures.iter().find(|signature| kind(signature).as_deref() == Some("whitespace-concealment"));
        let every = if self.all_signatures.is_empty() { signatures } else { &self.all_signatures };
        let loader_check = build_corroborated_loader_check(every)?;
        let mut findings = Vec::new();
        for path in target.files() {
            if let Some(long_line) = long_line
                && globs_ok(path.shown(), long_line)
            {
                findings.extend(self.oversized_line(target, &path, long_line, &loader_check)?);
            }
            for signature in &masquerade {
                if globs_ok(path.shown(), signature) {
                    findings.extend(self.magic_byte_masquerade(target, &path, signature, svg_image)?);
                }
            }
            if let Some(concealment) = concealment
                && globs_ok(path.shown(), concealment)
            {
                findings.extend(self.whitespace_concealment(target, &path, concealment)?);
            }
        }
        Ok(findings)
    }
}
