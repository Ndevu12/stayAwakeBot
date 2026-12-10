//! Orders versions as semver does, for npm, Cargo, Go, Composer, NuGet and every SEMVER range.

use std::cmp::Ordering;

use saw_utils::characters::{is_digit, is_space};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::numbers::{UnboundedInt, int_from_text};

use super::whole_numbers::whole_number;
use super::{VersionError, VersionOrder};

const PADDED_RELEASE_FIELDS: usize = 4;

/// What a semver version sorts by: its release numbers, padded to four, then its prerelease.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SemverKey {
    release: Vec<UnboundedInt>,
    prerelease: Prerelease,
}

/// A version's prerelease: a version with one sorts below the same version without.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Prerelease {
    Marked(Vec<Identifier>),
    Unmarked,
}

/// One prerelease identifier: numbers sort below text, text by code point.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Identifier {
    Number(UnboundedInt),
    Text(Vec<u32>),
}

/// The semver ordering.
#[derive(Debug, Clone, Copy, Default)]
pub struct SemverOrder;

impl VersionOrder for SemverOrder {
    type Key = SemverKey;

    fn key(&self, version: &SurrogateText) -> Result<Option<SemverKey>, VersionError> {
        let points = version.code_points();
        let mut version = stripped(&points);
        if matches!(version.first().copied().and_then(char::from_u32), Some('v' | 'V')) {
            version = &version[1..];
        }
        let version = version.split(|point| *point == u32::from('+')).next().unwrap_or_default();
        let (release_part, prerelease_part) = match version.iter().position(|point| *point == u32::from('-')) {
            Some(dash) => (&version[..dash], &version[dash + 1..]),
            None => (version, &[][..]),
        };
        let mut release = Vec::new();
        for part in release_part.split(|point| *point == u32::from('.')) {
            let Some(number) = text_of(part).and_then(|text| int_from_text(&text, 10).ok()) else { return Ok(None) };
            release.push(number);
        }
        while release.len() < PADDED_RELEASE_FIELDS {
            release.push(UnboundedInt::default());
        }
        if prerelease_part.is_empty() {
            return Ok(Some(SemverKey { release, prerelease: Prerelease::Unmarked }));
        }
        let mut identifiers = Vec::new();
        for identifier in prerelease_part.split(|point| *point == u32::from('.')) {
            identifiers.push(match text_of(identifier).filter(|text| !text.is_empty() && text.chars().all(is_digit)) {
                Some(digits) => Identifier::Number(whole_number(&digits)?),
                None => Identifier::Text(identifier.to_vec()),
            });
        }
        Ok(Some(SemverKey { release, prerelease: Prerelease::Marked(identifiers) }))
    }

    fn compare(&self, left: &SemverKey, right: &SemverKey) -> Ordering {
        left.cmp(right)
    }
}

/// Strip white space from both ends of code points, as `str.strip` does. Takes them. Returns the
/// stripped slice.
fn stripped(points: &[u32]) -> &[u32] {
    let space = |point: &u32| char::from_u32(*point).is_some_and(is_space);
    let start = points.iter().position(|point| !space(point)).unwrap_or(points.len());
    let end = points.iter().rposition(|point| !space(point)).map_or(start, |last| last + 1);
    &points[start..end]
}

/// Write code points as text. Takes them. Returns the text, or None when one is a lone surrogate.
fn text_of(points: &[u32]) -> Option<String> {
    points.iter().map(|point| char::from_u32(*point)).collect()
}
