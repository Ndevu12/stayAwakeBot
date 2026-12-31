//! Finds the `FROM` lines that name a base image by a tag that can change: no tag, or `latest`,
//! and no digest.

use saw_utils::dockerfile::{Dockerfile, Stage};

use crate::matchers::weakness::{clipped, weakness_finding};
use crate::matchers::{FilePath, MatchedFinding};
use crate::signatures::Signature;

/// Gives what is weak about a stage's base image, or None for one pinned, read only in part, or an earlier stage.
fn weak_reference(stage: &Stage) -> Option<&'static str> {
    let read = &stage.image_read;
    if stage.base_stage.is_some() || stage.image.is_scratch() || !read.unresolved.is_empty() || read.text.is_empty() || read.text.contains('$') {
        return None;
    }
    if stage.image.digest.is_some() {
        return None;
    }
    match stage.image.tag.as_deref() {
        None => Some("names no tag and no digest"),
        Some(tag) if tag.eq_ignore_ascii_case("latest") => Some("uses the latest tag and no digest"),
        Some(_) => None,
    }
}

/// Finds each stage whose base image can change from one build to the next.
pub fn findings(signature: &Signature, path: &FilePath, dockerfile: &Dockerfile) -> Vec<MatchedFinding> {
    let mut found = Vec::new();
    for stage in &dockerfile.stages {
        let Some(weak) = weak_reference(stage) else { continue };
        let line = dockerfile.stage_instructions(stage).first().and_then(|from| u64::try_from(from.line).ok());
        let evidence = format!("FROM {} {weak}, so each build can pull a different image", clipped(&stage.image_read.text));
        found.push(weakness_finding(signature, path, evidence, line));
    }
    found
}
