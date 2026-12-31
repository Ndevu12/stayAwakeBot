//! Finds the containers that pull their image on every start by a tag that can change: no digest,
//! and a pull policy of Always, written or taken by default for the `latest` tag or none.

use saw_utils::dockerfile::ImageReference;

use crate::matchers::kubernetes::workloads::Container;
use crate::matchers::weakness::{clipped, weakness_finding};
use crate::matchers::{FilePath, MatchedFinding};
use crate::signatures::Signature;

/// Gives how a container's image is pulled on every start, or None for an image pinned or pulled once.
fn pulled_on_every_start(container: &Container) -> Option<&'static str> {
    let image = container.image.trim();
    if image.is_empty() || image.contains('$') {
        return None;
    }
    let reference = ImageReference::parse(image);
    if reference.digest.is_some() {
        return None;
    }
    let tag_can_move = reference.tag.as_deref().is_none_or(|tag| tag.eq_ignore_ascii_case("latest"));
    let policy = container.body.get("imagePullPolicy").and_then(|policy| policy.as_text_replacing_surrogates());
    match policy.as_deref().map(str::trim) {
        Some("Always") => Some("imagePullPolicy is Always"),
        None if tag_can_move => Some("imagePullPolicy is unset, which is Always for this tag"),
        _ => None,
    }
}

/// Finds a container whose image a restart can swap for whatever its tag names then.
pub fn mutable_image_finding(signature: &Signature, path: &FilePath, container: &Container, line: Option<u64>) -> Option<MatchedFinding> {
    let policy = pulled_on_every_start(container)?;
    let evidence = format!(
        "{}: image {} has no digest and {policy}, so a restart can run a different image",
        container.shown,
        clipped(container.image.trim())
    );
    Some(weakness_finding(signature, path, evidence, line))
}
