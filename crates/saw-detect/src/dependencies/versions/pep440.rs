//! Orders versions as PEP 440 does, for PyPI.

use std::cmp::Ordering;
use std::sync::LazyLock;

use saw_utils::characters::lowercase_text;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::numbers::UnboundedInt;
use saw_utils::patterns::{Pattern, PatternError};
use saw_utils::text_forms::quoted_text;

use crate::dependencies::advisories::raised::Raised;

use super::whole_numbers::whole_number;
use super::{VersionError, VersionOrder};
use saw_utils::program_text::stripped;

const VERSION_FORM: &str = concat!(
    r"^\s*v?",
    r"(?:(?P<epoch>[0-9]+)!)?",
    r"(?P<release>[0-9]+(?:\.[0-9]+)*)",
    r"(?:[-_.]?(?P<pre_l>alpha|beta|preview|pre|rc|a|b|c)[-_.]?(?P<pre_n>[0-9]+)?)?",
    r"(?P<post>(?:-(?P<post_n1>[0-9]+))|(?:[-_.]?(?:post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?))?",
    r"(?P<dev>[-_.]?dev[-_.]?(?P<dev_n>[0-9]+)?)?",
    r"(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?",
    r"\s*$",
);
const EPOCH: usize = 1;
const RELEASE: usize = 2;
const PRE_LABEL: usize = 3;
const PRE_NUMBER: usize = 4;
const POST: usize = 5;
const POST_AFTER_DASH: usize = 6;
const POST_AFTER_LABEL: usize = 7;
const DEV: usize = 8;
const DEV_NUMBER: usize = 9;

const RANK_OF_EACH_PRE_LABEL: [(&str, i8); 8] =
    [("a", 0), ("alpha", 0), ("b", 1), ("beta", 1), ("c", 2), ("rc", 2), ("pre", 2), ("preview", 2)];

static VERSION_PATTERN: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::ignoring_case(VERSION_FORM));

/// What a PEP 440 version sorts by: epoch, release without trailing zeros, then the pre-release,
/// post-release and development parts.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pep440Key {
    epoch: UnboundedInt,
    release: Vec<UnboundedInt>,
    pre: (i8, i8, UnboundedInt),
    post: (i8, UnboundedInt),
    dev: (i8, UnboundedInt),
}

/// The PEP 440 ordering.
#[derive(Debug, Clone, Copy, Default)]
pub struct Pep440Order;

impl VersionOrder for Pep440Order {
    type Key = Pep440Key;

    fn key(&self, version: &SurrogateText) -> Result<Option<Pep440Key>, VersionError> {
        let text = lowercase_text(stripped(&version.as_replaced_str()));
        let pattern = VERSION_PATTERN.as_ref().map_err(Clone::clone)?;
        let Some(found) = pattern.match_at(&text, 0)? else { return Ok(None) };
        let epoch = found.group(EPOCH).map_or(Ok(UnboundedInt::default()), whole_number)?;
        let mut release = Vec::new();
        for part in found.group(RELEASE).unwrap_or_default().split('.') {
            release.push(whole_number(part)?);
        }
        while release.len() > 1 && release.last() == Some(&UnboundedInt::default()) {
            release.pop();
        }
        let pre = match found.group(PRE_LABEL) {
            Some(label) => Some((rank_of(label)?, found.group(PRE_NUMBER).map_or(Ok(UnboundedInt::default()), whole_number)?)),
            None => None,
        };
        let post = match found.group(POST) {
            Some(_) => Some(found.group(POST_AFTER_DASH).or(found.group(POST_AFTER_LABEL)).map_or(Ok(UnboundedInt::default()), whole_number)?),
            None => None,
        };
        let dev = match found.group(DEV) {
            Some(_) => Some(found.group(DEV_NUMBER).map_or(Ok(UnboundedInt::default()), whole_number)?),
            None => None,
        };
        let zero = UnboundedInt::default;
        let pre_key = match (pre, &post, &dev) {
            (None, None, Some(_)) => (-1, 0, zero()),
            (None, _, _) => (1, 0, zero()),
            (Some((rank, number)), _, _) => (0, rank, number),
        };
        let post_key = post.map_or((-1, zero()), |number| (0, number));
        let dev_key = dev.map_or((1, zero()), |number| (0, number));
        Ok(Some(Pep440Key { epoch, release, pre: pre_key, post: post_key, dev: dev_key }))
    }

    fn compare(&self, left: &Pep440Key, right: &Pep440Key) -> Ordering {
        left.cmp(right)
    }
}

/// Rank a pre-release label. Takes the label as matched. Returns its rank, or the KeyError main
/// raises for a label the pattern matched only by ignoring case.
fn rank_of(label: &str) -> Result<i8, VersionError> {
    RANK_OF_EACH_PRE_LABEL
        .iter()
        .find(|(name, _)| *name == label)
        .map(|(_, rank)| *rank)
        .ok_or_else(|| VersionError::Raised(Raised::new("KeyError", quoted_text(label))))
}
