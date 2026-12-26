//! Names the repository a copy stands for wherever a scan of the copy names the copy's folder.

use std::path::Path;

use saw_model::finding::Finding;
use saw_platform::files::path_text;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::judge::Evidence;

/// The folder of a copy, and the repository to name in its place.
pub(super) struct CopiedPaths {
    copy: String,
    repository: String,
}

impl CopiedPaths {
    pub(super) fn new(copy: &Path, repository: &Path) -> CopiedPaths {
        let shown = |folder: &Path| path_text(folder).with_surrogates_replaced();
        CopiedPaths { copy: shown(copy), repository: shown(repository) }
    }

    /// Name the repository in a line.
    pub(super) fn in_text(&self, line: &str) -> String {
        line.replace(&self.copy, &self.repository)
    }

    /// Name the repository in what a finding shows of its file.
    pub(super) fn in_finding(&self, finding: &mut Finding) {
        if let Some(evidence) = finding.evidence.as_ref().map(SurrogateText::with_surrogates_replaced).filter(|evidence| evidence.contains(&self.copy)) {
            finding.evidence = Some(self.in_text(&evidence).into());
        }
    }
}

impl Evidence {
    /// Name the repository in everything an examination of its copy says.
    pub(super) fn name_the_repository(&mut self, paths: &CopiedPaths) {
        self.by_matcher.values_mut().flatten().for_each(|finding| paths.in_finding(finding));
        for line in self.read_errors.iter_mut().chain(&mut self.coverage_notes).chain(&mut self.merges_left_unchecked) {
            *line = paths.in_text(line);
        }
    }
}
