//! Grades whether a gate is current: its action pin against the latest SAW Guard release, and the
//! scanner version it pins against the latest saw release.

use std::cmp::Ordering;
use std::sync::OnceLock;

use saw_model::gate::{Freshness, FreshnessState, Pin};
use saw_platform::network::github::releases::{latest_release, ref_commit_sha};
use saw_platform::network::github::Fetch;
use saw_utils::characters::{decimal_value, is_space, lowercase_text};
use saw_utils::data_value::Value;

use super::constants::{SAW_GUARD_NAME, SAW_GUARD_OWNER, SAW_GUARD_REPO};
use super::refs::SawGuardRef;
use super::value_text::{folded_text, stripped_text};
use saw_utils::characters::first_characters;

const SCANNER_OWNER: &str = "Ndevu12";
const SCANNER_REPO: &str = "stayAwakeBot";

/// The latest SAW Guard release, its tag and the commit it names, and the latest saw version, each read once for a whole sweep.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LatestSawGuard {
    pub tag: Option<String>,
    commit: OnceLock<String>,
    scanner: OnceLock<Option<String>>,
}

impl LatestSawGuard {
    /// Give the commit the release's tag names, read again while no read has given it.
    fn commit(&self, tag: &str, fetch: Fetch<'_>, token: Option<&str>) -> Option<&str> {
        if self.commit.get().is_none() {
            let read = ref_commit_sha(fetch, SAW_GUARD_OWNER, SAW_GUARD_REPO, &format!("refs/tags/{tag}"), token);
            if let Some(commit) = read.filter(|commit| !commit.is_empty()) {
                let _ = self.commit.set(commit);
            }
        }
        self.commit.get().map(String::as_str)
    }

    /// Give the latest saw version, read on first use.
    fn scanner_version(&self, fetch: Fetch<'_>, token: Option<&str>) -> Option<&str> {
        self.scanner.get_or_init(|| latest_scanner_version(fetch, token)).as_deref()
    }

    /// Tell whether a release a gate was compared with could not be read.
    pub fn unread(&self) -> bool {
        self.tag.is_none() || self.commit.get().is_none() || self.scanner.get().is_some_and(Option::is_none)
    }
}

/// Read the latest SAW Guard release and the commit its tag names.
pub fn latest_saw_guard(fetch: Fetch<'_>, token: Option<&str>) -> LatestSawGuard {
    let tag = latest_release(fetch, SAW_GUARD_OWNER, SAW_GUARD_REPO, token).and_then(|release| release.get("tag_name")).filter(Value::is_truthy);
    let Some(tag) = tag.map(|tag| tag.display_text()) else { return LatestSawGuard::default() };
    let latest = LatestSawGuard { tag: Some(tag.clone()), ..LatestSawGuard::default() };
    latest.commit(&tag, fetch, token);
    latest
}

/// Grade a gate's action pin against the latest SAW Guard release, reading the release's commit
/// again after the sweep failed to.
pub fn freshness(gate: &SawGuardRef, latest: &LatestSawGuard, fetch: Fetch<'_>, token: Option<&str>) -> Freshness {
    let graded = |ok: bool, tag: &str, detail: String| Freshness::new(if ok { FreshnessState::Fresh } else { FreshnessState::Behind }, Some(tag), if ok { "" } else { &detail });
    match (gate.pin, latest.tag.as_deref()) {
        (Pin::Floating, tag) => Freshness::new(FreshnessState::Floating, tag, "a moving alias \u{2014} tracks its line automatically; pin a SHA for reproducibility"),
        (_, None) => Freshness::new(FreshnessState::Unknown, None, &format!("couldn't reach the {SAW_GUARD_NAME} releases API")),
        (Pin::Tag, Some(tag)) => graded(gate.action_ref == tag, tag, format!("pinned {}, latest release is {tag}", gate.action_ref)),
        (Pin::Sha, Some(tag)) => {
            let Some(sha) = latest.commit(tag, fetch, token) else {
                return Freshness::new(FreshnessState::Unknown, Some(tag), "couldn't resolve the latest release commit");
            };
            let detail = format!("pinned {}\u{2026}, {tag} is {}\u{2026}", first_characters(&gate.action_ref, 12), first_characters(sha, 12));
            graded(lowercase_text(&gate.action_ref) == lowercase_text(sha), tag, detail)
        }
    }
}

/// Tell whether a text is three runs of decimal digits joined by dots.
pub(super) fn is_version(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    parts.len() == 3 && parts.iter().all(|part| !part.is_empty() && part.chars().all(|ch| decimal_value(ch).is_some()))
}

/// Read the latest saw release's version, none when it cannot be read or is not a version.
pub fn latest_scanner_version(fetch: Fetch<'_>, token: Option<&str>) -> Option<String> {
    let tag = latest_release(fetch, SCANNER_OWNER, SCANNER_REPO, token)?.get("tag_name")?;
    let tag = tag.as_text()?;
    let version = tag.trim_start_matches(['v', 'V']).trim_matches(is_space).to_string();
    is_version(&version).then_some(version)
}

/// Read what a gate's `version:` input says, none when it is absent or blank.
fn scanner_input(gate: &SawGuardRef) -> Option<String> {
    let inputs = gate.inputs.as_ref().and_then(Value::as_map)?;
    let (_, value) = inputs.iter().find(|(name, _)| folded_text(name) == "version")?;
    Some(stripped_text(&value).trim_matches(['\'', '"']).to_string()).filter(|_| value != Value::Null).filter(|version| !version.is_empty())
}

/// Read the scanner version a gate pins through its `version:` input, none when it pins none.
pub fn pinned_scanner_version(gate: &SawGuardRef) -> Option<String> {
    scanner_input(gate).filter(|version| is_version(version))
}

/// Compare two runs of decimal digits by the numbers they write.
fn compare_numbers(left: &str, right: &str) -> Ordering {
    let digits = |text: &str| -> Vec<u32> {
        let all: Vec<u32> = text.chars().filter_map(decimal_value).collect();
        let first = all.iter().position(|digit| *digit != 0).unwrap_or(all.len());
        all[first..].to_vec()
    };
    let (left, right) = (digits(left), digits(right));
    left.len().cmp(&right.len()).then_with(|| left.cmp(&right))
}

/// Tell whether one version is older than another.
pub(super) fn older(current: &str, latest: &str) -> bool {
    let ordering = current.split('.').zip(latest.split('.')).map(|(left, right)| compare_numbers(left, right)).find(|ordering| ordering.is_ne());
    ordering == Some(Ordering::Less)
}

/// Grade the scanner version a gate pins against the latest saw release.
pub fn scanner_freshness(gate: &SawGuardRef, latest: &LatestSawGuard, fetch: Fetch<'_>, token: Option<&str>) -> Freshness {
    let latest = latest.scanner_version(fetch, token);
    let Some(pinned) = scanner_input(gate) else {
        return Freshness::new(FreshnessState::Floating, latest, "no saw version pinned \u{2014} installs the latest at run time");
    };
    if !is_version(&pinned) {
        return Freshness::new(FreshnessState::Unknown, latest, "the workflow's `version` is not a release number; write it in full and without a `v`, such as 0.21.0");
    }
    match latest {
        None => Freshness::new(FreshnessState::Unknown, None, "couldn't reach the saw releases API"),
        Some(latest) if older(&pinned, latest) => Freshness::new(FreshnessState::Behind, Some(latest), &format!("pins saw {pinned}, latest release is {latest}")),
        Some(_) => Freshness::new(FreshnessState::Fresh, latest, ""),
    }
}
