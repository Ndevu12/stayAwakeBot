//! The engine's own answers a fix runs on: whether written content still confirms a payload, and
//! which hook scripts are saw's when taking payload settings out.

use std::path::Path;

use saw_detect::matchers::git_exec_surface::GitExecSurfaceMatcher;
use saw_detect::obfuscation::analyze_file;
use saw_detect::signatures::Signature;
use saw_engine::examiner::registry::{corroborators, saws_own_hooks};
use saw_engine::judge::names_the_place;
use saw_engine::policy::Policy;
use saw_engine::scan::{ContentVerdict, ScanSession, WrittenAs};
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::remediation::oracle::{ContentJudge, MATERIALIZE_ERROR, SCAN_ERROR};

/// Judges content by scanning it alone in the session's scratch area with the policy's payload matchers.
pub struct ScanJudge<'a> {
    pub session: &'a ScanSession,
    pub policy: &'a Policy,
}

impl ContentJudge for ScanJudge<'_> {
    fn confirms(&self, content: &[u8], path: &str, is_symlink: bool) -> Option<String> {
        let written_as = if is_symlink { WrittenAs::Link } else { WrittenAs::File };
        judged(self.session.content_confirms(self.policy, content, Path::new(path), written_as))
    }

    fn is_named_by_the_operator(&self, file: &SurrogateText) -> bool {
        names_the_place(self.policy.allowlist(), file)
    }
}

/// Turn the engine's verdict into the judge's answer: the signature, None when clean, else the failed step's error.
pub fn judged(verdict: ContentVerdict) -> Option<String> {
    match verdict {
        ContentVerdict::Confirms(signature) => Some(signature),
        ContentVerdict::Clean => None,
        ContentVerdict::CouldNotWrite => Some(MATERIALIZE_ERROR.to_string()),
        ContentVerdict::CouldNotScan => Some(SCAN_ERROR.to_string()),
    }
}

/// Build the matcher taking payload settings out grades with, knowing saw's own hook scripts.
pub fn settings_matcher(every_signature: &[Signature]) -> GitExecSurfaceMatcher {
    GitExecSurfaceMatcher::new(corroborators(), every_signature.to_vec(), saws_own_hooks(), Box::new(analyze_file))
}
