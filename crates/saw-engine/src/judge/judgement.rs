//! The engine's judgement of one subject, made by the judge alone and read by every other part.

use saw_model::documents::scan::Verdict;
use saw_model::finding::{Confidence, Finding};
use saw_model::judgement::{Coverage, Outcome, Source};
use saw_utils::encodings::surrogate_text::SurrogateText;

/// The judgement of one subject: what `main` reports as one target's result, with its coverage.
#[derive(Debug, Clone, PartialEq)]
pub struct Judgement {
    pub(super) target: SurrogateText,
    pub(super) source: Source,
    pub(super) findings: Vec<Finding>,
    pub(super) advisories: Vec<Finding>,
    pub(super) informational: Vec<Finding>,
    pub(super) notes: Vec<SurrogateText>,
    pub(super) stored_payload: Option<String>,
    pub(super) coverage: Coverage,
    /// What could not be read, which the unreadable gap names.
    pub(super) read_errors: Vec<String>,
    /// The merge commits the history check left unchecked, joined as their gap names them.
    pub(super) merges_left_unchecked: Option<String>,
    /// The files whose place on disk another file has, read from git.
    pub(super) hidden_on_disk: Vec<SurrogateText>,
}

impl Judgement {
    /// Start the judgement of a subject with nothing found. Takes the subject's name and where it came
    /// from. Returns the judgement.
    pub(super) fn of(target: SurrogateText, source: Source) -> Judgement {
        Judgement {
            target,
            source,
            findings: Vec::new(),
            advisories: Vec::new(),
            informational: Vec::new(),
            notes: Vec::new(),
            stored_payload: None,
            coverage: Coverage::default(),
            read_errors: Vec::new(),
            merges_left_unchecked: None,
            hidden_on_disk: Vec::new(),
        }
    }

    /// Date the findings. Takes the dating, which sets when each finding went in and returns a note
    /// for each reason findings were left undated.
    pub fn date_findings(&mut self, dating: impl FnOnce(&mut [Finding]) -> Vec<SurrogateText>) {
        let notes = dating(&mut self.findings);
        self.notes.extend(notes);
    }

    /// Return the subject's name.
    pub fn target(&self) -> &SurrogateText {
        &self.target
    }

    /// Return where the subject came from.
    pub fn source(&self) -> Source {
        self.source
    }

    /// Return the findings that decide the verdict, most severe first.
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// Return the dependency advisories, most severe first.
    pub fn advisories(&self) -> &[Finding] {
        &self.advisories
    }

    /// Return the informational findings.
    pub fn informational(&self) -> &[Finding] {
        &self.informational
    }

    /// Return the notes on the subject.
    pub fn notes(&self) -> &[SurrogateText] {
        &self.notes
    }

    /// Return the path of a copy of a payload the subject stores, if any.
    pub fn stored_payload(&self) -> Option<&str> {
        self.stored_payload.as_deref()
    }

    /// Record the sentence that names the payloads the subject's history still stores. Takes it.
    pub fn keep_stored_payload(&mut self, sentence: String) {
        self.stored_payload = Some(sentence);
    }

    /// Return the merge commits the history check left unchecked, joined, if any.
    pub fn merges_left_unchecked(&self) -> Option<&str> {
        self.merges_left_unchecked.as_deref()
    }

    /// Name the files whose place on disk another file has: a finding there is not in the file the disk shows.
    pub fn hidden_on_disk(&self) -> &[SurrogateText] {
        &self.hidden_on_disk
    }

    /// Record the files whose place on disk another file has.
    pub fn keep_hidden_on_disk(&mut self, names: impl IntoIterator<Item = SurrogateText>) {
        self.hidden_on_disk.extend(names);
    }

    /// Return how much of the subject was read.
    pub fn coverage(&self) -> &Coverage {
        &self.coverage
    }

    /// Return the verdict the findings give. Returns infected when one is confirmed, suspicious when
    /// one is heuristic, residue when every one is residue, and clean when there are none.
    pub fn verdict(&self) -> Verdict {
        if self.findings.is_empty() {
            Verdict::Clean
        } else if self.findings.iter().any(|finding| finding.confidence == Confidence::Confirmed) {
            Verdict::Infected
        } else if self.findings.iter().any(|finding| finding.confidence == Confidence::Heuristic) {
            Verdict::Suspicious
        } else {
            Verdict::Residue
        }
    }

    /// Return the outcome, the verdict ranked with the coverage. Returns infected first, then not
    /// verified when part of the subject was not read, then the verdict.
    pub fn outcome(&self) -> Outcome {
        match self.verdict() {
            Verdict::Infected => Outcome::Infected,
            _ if !self.coverage.is_complete() => Outcome::NotVerified,
            Verdict::Suspicious => Outcome::Suspicious,
            Verdict::Residue => Outcome::Residue,
            Verdict::Clean => Outcome::Clean,
        }
    }

    /// Name each gap in the reading of the subject. Returns their details joined by semicolons, or
    /// None for a complete reading.
    pub fn error(&self) -> Option<String> {
        (!self.coverage.is_complete())
            .then(|| self.coverage.gaps.iter().map(|gap| gap.detail.as_str()).collect::<Vec<_>>().join("; "))
    }
}
