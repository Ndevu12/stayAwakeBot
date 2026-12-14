//! Matches packed or obfuscated code in authored files and under extensions saw does not know.

use saw_utils::encodings::surrogate_text::SurrogateStr;
use crate::extensions::{BINARY_MAGIC, DENSE_TEXT_EXTS, FONT_MAGIC, extension_of, is_source_ext};
use crate::matchers::base::build_corroborated_loader_check;
use crate::matchers::content::Corroborators;
use crate::matchers::{FilePath, MatchedFinding, Matcher, MatcherError, Target, finding_of};
use crate::obfuscation::{AUTHORED_OBFUSCATABLE_EXTS, AnalyzeFile, is_generated_context};
use crate::signatures::Signature;

/// The matcher of packed code.
pub struct ObfuscationMatcher {
    analyze: AnalyzeFile,
    corroborators: Corroborators,
    all_signatures: Vec<Signature>,
}

impl ObfuscationMatcher {
    /// Build the matcher. Takes the obfuscation analysis, the corroborators the loader check holds
    /// fingerprints to, and every signature of the database. Returns the matcher.
    pub fn new(analyze: AnalyzeFile, corroborators: Corroborators, all_signatures: Vec<Signature>) -> ObfuscationMatcher {
        ObfuscationMatcher { analyze, corroborators, all_signatures }
    }
}

fn recognised(ext: &str) -> bool {
    is_source_ext(ext)
        || FONT_MAGIC.iter().any(|(known, _, _)| *known == ext)
        || BINARY_MAGIC.iter().any(|(known, _, _)| *known == ext)
        || DENSE_TEXT_EXTS.contains(&ext)
}

fn emit(signature: &Signature, path: &FilePath, evidence: String) -> MatchedFinding {
    let mut finding = finding_of(signature, path);
    finding.evidence = Some(evidence.into());
    finding.vector = Some(signature.category());
    finding.composed_evidence = true;
    MatchedFinding { finding, matched_text: None }
}

impl Matcher for ObfuscationMatcher {
    fn handles(&self) -> &'static str {
        "obfuscation"
    }

    fn partitionable(&self) -> bool {
        true
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        let of_kind = |kind: &str| signatures.iter().find(|signature| signature.get("kind").map(|value| value.display_text()).as_deref() == Some(kind));
        let source = of_kind("obfuscated-file");
        let build_artifact = of_kind("obfuscated-build-artifact");
        let inspect_build_outputs = target.scan_build_outputs() && build_artifact.is_some();
        if source.is_none() && !inspect_build_outputs {
            return Ok(Vec::new());
        }
        let every = if self.all_signatures.is_empty() { signatures } else { &self.all_signatures };
        let loader_check = build_corroborated_loader_check(every)?;
        let mut findings = Vec::new();
        for path in target.files() {
            let ext = extension_of(path.shown());
            if !AUTHORED_OBFUSCATABLE_EXTS.contains(&ext.as_str()) {
                if let Some(source) = source
                    && !recognised(&ext)
                    && !is_generated_context(path.shown())?
                    && let Some(text) = target.read_text(&path).filter(|text| !text.is_empty())
                    && let Some(reason) = (self.analyze)(&text, &ext, false)?
                {
                    findings.push(emit(source, &path, format!("packed content under an unrecognised extension: {reason}")));
                }
                continue;
            }
            if is_generated_context(path.shown())? {
                if inspect_build_outputs
                    && let Some(build_artifact) = build_artifact
                    && let Some(text) = target.read_text(&path).filter(|text| !text.is_empty())
                    && let Some(reason) = (self.analyze)(&text, &ext, true)?
                {
                    findings.push(emit(build_artifact, &path, reason));
                }
                continue;
            }
            let Some(source) = source else { continue };
            let Some(text) = target.read_text(&path).filter(|text| !text.is_empty()) else { continue };
            if let Some(hit) = loader_check.check(SurrogateStr::Text(&text), &self.corroborators)? {
                findings.push(emit(source, &path, format!("loader fingerprint on raw content: {hit}")));
                continue;
            }
            if let Some(reason) = (self.analyze)(&text, &ext, false)? {
                findings.push(emit(source, &path, reason));
            }
        }
        Ok(findings)
    }
}
