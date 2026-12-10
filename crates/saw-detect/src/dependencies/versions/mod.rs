//! The order of versions in each ecosystem, and whether a version falls in an advisory's range.

mod maven;
mod pep440;
mod ranges;
mod rubygems;
mod semver;
mod sorting;
mod whole_numbers;

use std::cmp::Ordering;
use std::fmt;

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::PatternError;

use crate::dependencies::advisories::raised::Raised;
use crate::dependencies::ecosystems::canonical_ecosystem;

pub use maven::{MavenItems, MavenOrder};
pub use pep440::{Pep440Key, Pep440Order};
pub use ranges::{fixed_version_for, is_version_in_range, version_in_any_range};
pub use rubygems::{RubyGemsOrder, RubyGemsSegments};
pub use semver::{SemverKey, SemverOrder};
pub use sorting::sorted_order;

/// One ecosystem's rule for ordering its versions.
pub trait VersionOrder {
    /// What a version sorts by.
    type Key;

    /// Read a version into what it sorts by. Takes the version. Returns the key, None for a version
    /// the rule cannot read, or the ValueError main raises reading it.
    fn key(&self, version: &SurrogateText) -> Result<Option<Self::Key>, VersionError>;

    /// Order two keys as main's comparison of them does. Takes both. Returns the ordering.
    fn compare(&self, left: &Self::Key, right: &Self::Key) -> Ordering;
}

/// Why a version could not be ordered: the error main raises reading it, or a pattern search that
/// stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionError {
    /// The exception main raises, with its text.
    Raised(Raised),
    /// A pattern search ran past its step budget.
    Pattern(PatternError),
}

impl From<Raised> for VersionError {
    fn from(error: Raised) -> VersionError {
        VersionError::Raised(error)
    }
}

impl From<PatternError> for VersionError {
    fn from(error: PatternError) -> VersionError {
        VersionError::Pattern(error)
    }
}

impl fmt::Display for VersionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VersionError::Raised(error) => formatter.write_str(&error.text),
            VersionError::Pattern(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for VersionError {}

/// The rules versions are ordered by, one per ordering main knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    Semver,
    Pep440,
    RubyGems,
    Maven,
}

const RULE_OF_EACH_ECOSYSTEM: [(&str, Rule); 8] = [
    ("npm", Rule::Semver),
    ("cargo", Rule::Semver),
    ("golang", Rule::Semver),
    ("composer", Rule::Semver),
    ("nuget", Rule::Semver),
    ("pypi", Rule::Pep440),
    ("gem", Rule::RubyGems),
    ("maven", Rule::Maven),
];

/// Choose the rule that orders a range's versions. Takes the range's type and the ecosystem the
/// version is audited in. Returns the rule, or None for a range type or ecosystem no rule orders.
pub fn rule_for(range_type: &SurrogateText, ecosystem: &SurrogateText) -> Option<Rule> {
    match range_type.as_str() {
        Some("SEMVER") => Some(Rule::Semver),
        Some("ECOSYSTEM") => {
            let ecosystem = canonical_ecosystem(ecosystem);
            RULE_OF_EACH_ECOSYSTEM.iter().find(|(name, _)| ecosystem.as_str() == Some(name)).map(|(_, rule)| *rule)
        }
        _ => None,
    }
}
