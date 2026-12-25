//! What a scan of a local target reads after the matchers: what its checkout holds beside its
//! files, and when each finding went in.

use super::LocalTarget;
use crate::examiner::checkout::checkout_evidence;
use crate::examiner::dating::date_findings;
use crate::judge::{CheckoutEvidence, Judgement};

impl<'a> LocalTarget<'a> {
    /// Record that the target is a folder, not a repository. Returns it.
    pub fn not_a_repository(self) -> LocalTarget<'a> {
        LocalTarget { is_repo: false, ..self }
    }

    /// Read what the target's checkout holds beside its files: the cleanup residue, and for a
    /// repository the copies a fix kept and what its history stores. Returns the evidence, or None
    /// for a target naming one file.
    pub fn checkout_evidence(&self) -> Option<CheckoutEvidence> {
        let git = self.git.filter(|_| self.is_repo);
        let stands_for = self.history_at.as_ref().map(|at| (at.repository.as_path(), at.revision.as_str()));
        (!self.names_one_file).then(|| checkout_evidence(&self.folder.scan_root(), git, stands_for))
    }

    /// Date the findings of the target's judgement from its repository's history. Takes the
    /// judgement. Leaves a target naming one file, a folder that is not a repository, or one read
    /// without git, undated.
    pub fn date(&self, judgement: &mut Judgement) {
        if let (false, true, Some(access)) = (self.names_one_file, self.is_repo, self.git) {
            let stands_for = self.history_at.as_ref().map(|at| (at.repository.as_path(), at.revision.as_str()));
            judgement.date_findings(|findings| date_findings(findings, &self.folder.scan_root(), access, stands_for));
        }
    }
}
