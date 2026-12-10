//! Tells whether a version falls in an advisory's affected ranges, and which fixed version to move to.

use std::cmp::Ordering;

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::dependencies::advisories::osv::OsvRange;

use super::sorting::sorted_order;
use super::{MavenOrder, Pep440Order, RubyGemsOrder, Rule, SemverOrder, VersionError, VersionOrder, rule_for};

const ALL_VERSIONS: &str = "0";

/// Tell whether a version falls inside a range, walking its events in version order. Takes the
/// version, the range and the ecosystem the version is audited in. Returns the answer, false for a
/// range type or ecosystem no rule orders or a version or bound the rule cannot read, or the error
/// main raises.
pub fn is_version_in_range(version: &SurrogateText, range: &OsvRange, ecosystem: &SurrogateText) -> Result<bool, VersionError> {
    match rule_for(&range.range_type, ecosystem) {
        None => Ok(false),
        Some(Rule::Semver) => in_range(&SemverOrder, version, range),
        Some(Rule::Pep440) => in_range(&Pep440Order, version, range),
        Some(Rule::RubyGems) => in_range(&RubyGemsOrder, version, range),
        Some(Rule::Maven) => in_range(&MavenOrder, version, range),
    }
}

/// Tell whether a version falls inside any of a list of ranges. Takes the version, the ranges and
/// the ecosystem. Returns the answer, or the error main raises.
pub fn version_in_any_range<'r>(
    version: &SurrogateText,
    ranges: impl IntoIterator<Item = &'r OsvRange>,
    ecosystem: &SurrogateText,
) -> Result<bool, VersionError> {
    for range in ranges {
        if is_version_in_range(version, range, ecosystem)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Read a bound under a rule, as main's key functions read any value: None for a value that is not
/// text. Takes the rule and the value. Returns the key, None, or the error main raises.
fn bound_key<O: VersionOrder>(order: &O, bound: &Value) -> Result<Option<O::Key>, VersionError> {
    match bound.to_surrogate_text() {
        Some(bound) => order.key(&bound),
        None => Ok(None),
    }
}

fn in_range<O: VersionOrder>(order: &O, version: &SurrogateText, range: &OsvRange) -> Result<bool, VersionError> {
    let Some(version) = order.key(version)? else { return Ok(false) };
    let mut events: Vec<(&Value, Option<O::Key>)> = Vec::new();
    for pair in range.event_pairs() {
        let (kind, bound) = pair?;
        if kind.as_text() == Some("introduced") && bound.as_text() == Some(ALL_VERSIONS) {
            events.push((kind, None));
            continue;
        }
        let Some(bound) = bound_key(order, bound)? else { return Ok(false) };
        events.push((kind, Some(bound)));
    }
    let below = |left: &(&Value, Option<O::Key>), right: &(&Value, Option<O::Key>)| match (&left.1, &right.1) {
        (None, Some(_)) => true,
        (Some(left), Some(right)) => order.compare(left, right) == Ordering::Less,
        _ => false,
    };
    let mut affected = false;
    for index in sorted_order(&events, &below) {
        let (kind, bound) = &events[index];
        let against = bound.as_ref().map(|bound| order.compare(&version, bound));
        match (kind.as_text(), against) {
            (Some("introduced"), None) => affected = true,
            (Some("introduced"), Some(order)) if order != Ordering::Less => affected = true,
            (Some("fixed"), Some(order)) if order != Ordering::Less => affected = false,
            (Some("last_affected"), Some(Ordering::Greater)) => affected = false,
            _ => {}
        }
    }
    Ok(affected)
}

/// A fixed version's key under the rule that read it.
enum FixKey {
    Semver(<SemverOrder as VersionOrder>::Key),
    Pep440(<Pep440Order as VersionOrder>::Key),
    RubyGems(<RubyGemsOrder as VersionOrder>::Key),
    Maven(<MavenOrder as VersionOrder>::Key),
}

impl FixKey {
    /// Order two keys read by the same rule. Takes the other. Returns the ordering, or None for keys
    /// of different rules, which main cannot compare.
    fn compared(&self, other: &FixKey) -> Option<Ordering> {
        match (self, other) {
            (FixKey::Semver(mine), FixKey::Semver(theirs)) => Some(SemverOrder.compare(mine, theirs)),
            (FixKey::Pep440(mine), FixKey::Pep440(theirs)) => Some(Pep440Order.compare(mine, theirs)),
            (FixKey::RubyGems(mine), FixKey::RubyGems(theirs)) => Some(RubyGemsOrder.compare(mine, theirs)),
            (FixKey::Maven(mine), FixKey::Maven(theirs)) => Some(MavenOrder.compare(mine, theirs)),
            _ => None,
        }
    }
}

/// Find the smallest fixed version above a version among the ranges that affect it. Takes the
/// version, the ranges and the ecosystem. Returns the fixed version, None when no fix lies above
/// it, or the error main raises.
pub fn fixed_version_for<'r>(
    version: &SurrogateText,
    ranges: impl IntoIterator<Item = &'r OsvRange>,
    ecosystem: &SurrogateText,
) -> Result<Option<SurrogateText>, VersionError> {
    let mut candidates: Vec<(FixKey, SurrogateText)> = Vec::new();
    for range in ranges {
        if !is_version_in_range(version, range, ecosystem)? {
            continue;
        }
        match rule_for(&range.range_type, ecosystem) {
            None => {}
            Some(Rule::Semver) => fixes_above(&SemverOrder, version, range, FixKey::Semver, &mut candidates)?,
            Some(Rule::Pep440) => fixes_above(&Pep440Order, version, range, FixKey::Pep440, &mut candidates)?,
            Some(Rule::RubyGems) => fixes_above(&RubyGemsOrder, version, range, FixKey::RubyGems, &mut candidates)?,
            Some(Rule::Maven) => fixes_above(&MavenOrder, version, range, FixKey::Maven, &mut candidates)?,
        }
    }
    Ok(smallest(&candidates).cloned())
}

fn fixes_above<O: VersionOrder>(
    order: &O,
    version: &SurrogateText,
    range: &OsvRange,
    wrapped: fn(O::Key) -> FixKey,
    candidates: &mut Vec<(FixKey, SurrogateText)>,
) -> Result<(), VersionError> {
    let Some(version) = order.key(version)? else { return Ok(()) };
    for pair in range.event_pairs() {
        let (kind, fixed) = pair?;
        if kind.as_text() != Some("fixed") {
            continue;
        }
        if let Some(key) = bound_key(order, fixed)?
            && order.compare(&key, &version) == Ordering::Greater
            && let Some(fixed) = fixed.to_surrogate_text()
        {
            candidates.push((wrapped(key), fixed));
        }
    }
    Ok(())
}

/// Pick the smallest candidate as Python's `min` picks it: by key then by text, or by text alone
/// when keys of different rules meet. Takes the candidates. Returns the chosen version, or None.
fn smallest(candidates: &[(FixKey, SurrogateText)]) -> Option<&SurrogateText> {
    let (first, rest) = candidates.split_first()?;
    let comparable = rest.iter().all(|(key, _)| key.compared(&first.0).is_some());
    let mut chosen = first;
    for candidate in rest {
        let below = match candidate.0.compared(&chosen.0).filter(|_| comparable) {
            Some(Ordering::Less) => true,
            Some(Ordering::Greater) => false,
            _ => text_below(&candidate.1, &chosen.1),
        };
        if below {
            chosen = candidate;
        }
    }
    Some(&chosen.1)
}

/// Tell whether one text sorts below another, code point by code point, as Python compares `str`.
/// Takes both. Returns the answer.
fn text_below(left: &SurrogateText, right: &SurrogateText) -> bool {
    match (left.as_str(), right.as_str()) {
        (Some(left), Some(right)) => left < right,
        _ => left.code_points() < right.code_points(),
    }
}
