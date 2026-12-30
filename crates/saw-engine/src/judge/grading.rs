//! Grades each finding by what its signature states and routes it: an advisory, a weakness and an
//! informational finding each apart, every other finding into the findings that decide the verdict.

use std::collections::{HashMap, HashSet};

use saw_detect::signatures::Signature;
use saw_model::finding::{Confidence, Finding};
use saw_utils::data_value::Value;

use super::Judgement;

/// The grade each signature states, keyed by the written signature id.
pub(super) struct Grades<'s> {
    stated: HashMap<String, Confidence>,
    weaknesses: HashSet<String>,
    when_installed: HashMap<String, &'s Signature>,
}

impl<'s> Grades<'s> {
    /// Read the grades the signatures state. Takes every signature. Returns the grades, a later
    /// signature's in place of an earlier one with the same id.
    pub(super) fn of(signatures: &[&'s Signature]) -> Grades<'s> {
        let mut grades = Grades { stated: HashMap::new(), weaknesses: HashSet::new(), when_installed: HashMap::new() };
        for signature in signatures {
            let id = signature.id();
            grades.stated.insert(id.clone(), grade(signature.get("confidence")));
            if signature.text("claim") == Some("weakness") {
                grades.weaknesses.insert(id.clone());
            } else {
                grades.weaknesses.remove(&id);
            }
            if signature.get("confidence_when_installed").is_some() {
                grades.when_installed.insert(id, signature);
            }
        }
        grades
    }

    /// Grade a finding and add it to the part of a judgement it belongs in.
    pub(super) fn route(&self, finding: Finding, judgement: &mut Judgement) {
        let finding = self.graded(finding);
        if finding.advisory_only {
            judgement.advisories.push(finding);
        } else if self.weaknesses.contains(finding.signature_id.as_str()) {
            judgement.weaknesses.push(finding);
        } else if self.states_informational(&finding) {
            judgement.informational.push(finding);
        } else {
            judgement.findings.push(finding);
        }
    }

    /// Give a finding the grade its signature states, an advisory its own.
    pub(super) fn graded(&self, finding: Finding) -> Finding {
        if finding.advisory_only {
            return finding;
        }
        let confidence = match self.when_installed.get(finding.signature_id.as_str()) {
            Some(signature) if !self.states_informational(&finding) => grade(signature.stated_at("confidence", &finding.shown_path())),
            _ => self.stated.get(finding.signature_id.as_str()).copied().unwrap_or(Confidence::Confirmed),
        };
        Finding { confidence, ..finding }
    }

    fn states_informational(&self, finding: &Finding) -> bool {
        self.stated.get(finding.signature_id.as_str()) == Some(&Confidence::Informational)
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
