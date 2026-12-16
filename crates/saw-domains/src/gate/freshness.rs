//! Grades whether a gate is current: its action pin against the latest SAW Guard release, and the
//! scanner version it pins against the latest saw release.

use std::cmp::Ordering;

use saw_model::gate::{Freshness, FreshnessState, Pin};
use saw_platform::network::github::releases::{latest_release, ref_commit_sha};
use saw_platform::network::github::Fetch;
use saw_utils::characters::{decimal_value, is_space, lowercase_text};
use saw_utils::data_value::Value;

use super::constants::{SAW_GUARD_NAME, SAW_GUARD_OWNER, SAW_GUARD_REPO};
use super::refs::SawGuardRef;
use super::value_text::{folded_text, stripped_text};

const SCANNER_OWNER: &str = "Ndevu12";
const SCANNER_REPO: &str = "stayAwakeBot";

/// The latest SAW Guard release, read once for a whole sweep: its tag and the commit it names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LatestSawGuard {
    pub tag: Option<String>,
    pub sha: Option<String>,
}

/// Read the latest SAW Guard release and the commit its tag names.
pub fn latest_saw_guard(fetch: Fetch<'_>, token: Option<&str>) -> LatestSawGuard {
    let tag = latest_release(fetch, SAW_GUARD_OWNER, SAW_GUARD_REPO, token).and_then(|release| release.get("tag_name")).filter(Value::is_truthy);
    let Some(tag) = tag.map(|tag| tag.display_text()) else { return LatestSawGuard::default() };
    let sha = ref_commit_sha(fetch, SAW_GUARD_OWNER, SAW_GUARD_REPO, &format!("tags/{tag}"), token);
    LatestSawGuard { tag: Some(tag), sha }
}

/// The first `count` characters of a text.
fn leading(text: &str, count: usize) -> String {
    text.chars().take(count).collect()
}

/// Grade a gate's action pin against the latest SAW Guard release, reading the release's commit
/// again after the sweep failed to.
pub fn freshness(gate: &SawGuardRef, latest: &LatestSawGuard, fetch: Fetch<'_>, token: Option<&str>) -> Freshness {
    let Some(tag) = latest.tag.as_deref() else {
        return Freshness::new(FreshnessState::Unknown, None, &format!("couldn't reach the {SAW_GUARD_NAME} releases API"));
    };
    let current = |ok: bool, detail: String| Freshness::new(if ok { FreshnessState::Fresh } else { FreshnessState::Behind }, Some(tag), if ok { "" } else { &detail });
    match gate.pin {
        Pin::Floating => Freshness::new(FreshnessState::Floating, Some(tag), "a moving alias \u{2014} tracks its line automatically; pin a SHA for reproducibility"),
        Pin::Tag => current(gate.action_ref == tag, format!("pinned {}, latest release is {tag}", gate.action_ref)),
        Pin::Sha => {
            let sha = latest.sha.clone().or_else(|| ref_commit_sha(fetch, SAW_GUARD_OWNER, SAW_GUARD_REPO, &format!("tags/{tag}"), token));
            let Some(sha) = sha.filter(|sha| !sha.is_empty()) else {
                return Freshness::new(FreshnessState::Unknown, Some(tag), "couldn't resolve the latest release commit");
            };
            let detail = format!("pinned {}\u{2026}, {tag} is {}\u{2026}", leading(&gate.action_ref, 12), leading(&sha, 12));
            current(lowercase_text(&gate.action_ref) == lowercase_text(&sha), detail)
        }
    }
}

/// Tell whether a text is three runs of decimal digits joined by dots.
fn is_version(text: &str) -> bool {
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

/// Read the scanner version a gate pins through its `version:` input, none when it pins none.
pub fn pinned_scanner_version(gate: &SawGuardRef) -> Option<String> {
    let inputs = gate.inputs.as_ref().and_then(Value::as_map)?;
    let (_, value) = inputs.iter().find(|(name, _)| folded_text(name) == "version")?;
    let version = stripped_text(&value).trim_matches(['\'', '"']).to_string();
    is_version(&version).then_some(version)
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
fn older(current: &str, latest: &str) -> bool {
    let ordering = current.split('.').zip(latest.split('.')).map(|(left, right)| compare_numbers(left, right)).find(|ordering| ordering.is_ne());
    ordering == Some(Ordering::Less)
}

/// Grade the scanner version a gate pins against the latest saw release.
pub fn scanner_freshness(gate: &SawGuardRef, fetch: Fetch<'_>, token: Option<&str>) -> Freshness {
    let Some(latest) = latest_scanner_version(fetch, token) else {
        return Freshness::new(FreshnessState::Unknown, None, "couldn't reach the saw releases API");
    };
    match pinned_scanner_version(gate) {
        None => Freshness::new(FreshnessState::Floating, Some(&latest), "no saw version pinned \u{2014} installs the latest at run time"),
        Some(current) if older(&current, &latest) => Freshness::new(FreshnessState::Behind, Some(&latest), &format!("pins saw {current}, latest release is {latest}")),
        Some(_) => Freshness::new(FreshnessState::Fresh, Some(&latest), ""),
    }
}
