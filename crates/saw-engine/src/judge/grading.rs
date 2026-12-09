//! Grades each finding by what its signature states and routes it: an advisory apart, an
//! informational finding apart, every other finding into the findings that decide the verdict.

use std::collections::HashMap;

use saw_detect::signatures::Signature;
use saw_model::finding::{Confidence, Finding};
use saw_model::judgement::Judgement;
use saw_utils::data_value::Value;

/// The grade each signature states, by signature id.
pub(super) struct Grades<'s> {
    stated: HashMap<&'s str, Confidence>,
    when_installed: HashMap<&'s str, &'s Signature>,
}

impl<'s> Grades<'s> {
    /// Read the grades the signatures state. Takes every signature. Returns the grades, a later
    /// signature's in place of an earlier one with the same id.
    pub(super) fn of(signatures: &[&'s Signature]) -> Grades<'s> {
        let mut grades = Grades { stated: HashMap::new(), when_installed: HashMap::new() };
        for signature in signatures {
            let Some(id) = signature.text("id") else { continue };
            grades.stated.insert(id, grade(signature.get("confidence")));
            if signature.get("confidence_when_installed").is_some() {
                grades.when_installed.insert(id, signature);
            }
        }
        grades
    }

    /// Grade a finding and add it where it belongs. Takes the finding and the judgement it joins.
    pub(super) fn route(&self, mut finding: Finding, judgement: &mut Judgement) {
        if finding.advisory_only {
            judgement.advisories.push(finding);
            return;
        }
        let stated = self.stated.get(finding.signature_id.as_str()).copied();
        if stated == Some(Confidence::Informational) {
            finding.confidence = Confidence::Informational;
            judgement.informational.push(finding);
            return;
        }
        finding.confidence = match self.when_installed.get(finding.signature_id.as_str()) {
            Some(signature) => grade(signature.stated_at("confidence", &finding.path)),
            None => stated.unwrap_or(Confidence::Confirmed),
        };
        judgement.findings.push(finding);
    }
}

fn grade(stated: Option<&Value>) -> Confidence {
    match stated.and_then(Value::as_text) {
        Some("heuristic") => Confidence::Heuristic,
        Some("residue") => Confidence::Residue,
        Some("informational") => Confidence::Informational,
        _ => Confidence::Confirmed,
    }
}
