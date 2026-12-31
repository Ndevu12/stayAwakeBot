//! Matches Dockerfiles and Containerfiles for the weak settings an image ships with: a credential in
//! a build variable, an application run as root, and a base image named by a tag that can change.

mod base_images;
mod credentials;
mod root_user;

use saw_utils::dockerfile::{is_dockerfile_name, read_dockerfile};

use crate::matchers::{FilePath, MatchedFinding, Matcher, MatcherError, Target};
use crate::signatures::Signature;

/// Tells whether a path names a Dockerfile or Containerfile.
fn is_dockerfile(path: &FilePath) -> bool {
    path.shown().rsplit('/').next().is_some_and(is_dockerfile_name)
}

/// The matcher of Dockerfiles and Containerfiles.
pub struct DockerfileMatcher;

impl Matcher for DockerfileMatcher {
    fn handles(&self) -> &'static str {
        "dockerfile"
    }

    fn partitionable(&self) -> bool {
        true
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        let by_kind = |kind: &str| signatures.iter().rev().find(|signature| signature.text("kind") == Some(kind));
        let mut findings = Vec::new();
        for path in target.files().into_iter().filter(is_dockerfile) {
            let Some(text) = target.read_text(&path) else { continue };
            let dockerfile = read_dockerfile(&text);
            for note in dockerfile.notes.iter().filter(|note| note.problem.leaves_instructions_unread()) {
                target.record_unread(format!("{}: {}: line {}: a heredoc is never closed, so the rest of the file reads as its body", self.handles(), path.shown(), note.line));
            }
            if let Some(signature) = by_kind("credential-in-build-variable") {
                findings.extend(credentials::findings(signature, &path, &dockerfile));
            }
            if let Some(signature) = by_kind("image-runs-as-root") {
                findings.extend(root_user::finding(signature, &path, &dockerfile));
            }
            if let Some(signature) = by_kind("base-image-tag-can-change") {
                findings.extend(base_images::findings(signature, &path, &dockerfile));
            }
        }
        Ok(findings)
    }
}
