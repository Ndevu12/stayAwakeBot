//! How each target stands in a report, and what the report says of the run as a whole.

use std::collections::BTreeSet;

use saw_utils::encodings::surrogate_text::{SurrogateText, SurrogateTextBuilder};

use crate::documents::scan::{Confidence, Finding, ScanDocument, TargetResult};

/// How a target stands, worst first: the order a report lists targets in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Standing {
    Infected,
    Suspicious,
    /// The target could not be fully scanned, so it is not clean.
    Unread,
    Residue,
    Clean,
}

impl TargetResult {
    /// Tell how the target stands: its verdict, except that a target that could not be fully
    /// scanned outranks residue and clean. Returns the standing.
    pub fn standing(&self) -> Standing {
        if self.infected {
            Standing::Infected
        } else if self.suspicious {
            Standing::Suspicious
        } else if self.error.as_deref().is_some_and(|error| !error.is_empty()) {
            Standing::Unread
        } else if self.residue {
            Standing::Residue
        } else {
            Standing::Clean
        }
    }

    /// Give each finding, advisory, weakness and accepted finding, to change its words.
    pub fn every_finding_mut(&mut self) -> impl Iterator<Item = &mut Finding> {
        self.findings.iter_mut().chain(self.advisories.iter_mut()).chain(self.weaknesses.iter_mut()).chain(self.accepted.iter_mut().map(|accepted| &mut accepted.finding))
    }
}

impl ScanDocument {
    /// Tell whether the run scanned at least one target and every target was read and found clean.
    /// Returns the answer.
    pub fn fully_clean(&self) -> bool {
        !self.results.is_empty() && self.results.iter().all(|result| result.standing() == Standing::Clean)
    }

    /// Count the findings the operator's allowlist accepts.
    pub fn accepted(&self) -> usize {
        self.results.iter().map(|result| result.accepted.len()).sum()
    }

    /// Count the targets that could not be fully scanned. Returns the count.
    pub fn unread_targets(&self) -> usize {
        self.results.iter().filter(|result| result.error.as_deref().is_some_and(|error| !error.is_empty())).count()
    }

    /// Name the confirmed findings, in folders on this machine, of a code loader or of other code
    /// that runs when the folder is opened, installed or built. Takes the signatures whose finding
    /// is such code. Returns each one's folder and path, once each, in the order found.
    pub fn code_that_runs_here(&self, runs_on_this_machine: &BTreeSet<String>) -> Vec<(SurrogateText, SurrogateText)> {
        let mut found: Vec<(SurrogateText, SurrogateText)> = Vec::new();
        for result in self.results.iter().filter(|result| result.source == "local") {
            for finding in &result.findings {
                let runs_here = finding.category == "code-loader" || runs_on_this_machine.contains(&finding.signature_id);
                if !runs_here || finding.confidence != Confidence::Confirmed {
                    continue;
                }
                let folder = if result.target.view().is_empty() { SurrogateText::from("a folder") } else { result.target.clone() };
                let path = if finding.path.view().is_empty() { SurrogateText::from("an unnamed file") } else { finding.path.clone() };
                if !found.iter().any(|(seen_folder, seen_path)| *seen_folder == folder && seen_path.code_points() == path.code_points()) {
                    found.push((folder, path));
                }
            }
        }
        found
    }
}

/// Join a folder and a path with `/`, lone surrogates kept. Takes them. Returns the joined text.
pub fn folder_and_path(folder: &SurrogateText, path: &SurrogateText) -> SurrogateText {
    let mut joined = SurrogateTextBuilder::default();
    joined.push_view(folder.view());
    joined.push_char('/');
    joined.push_view(path.view());
    joined.finish()
}
