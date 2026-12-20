//! Orders versions as RubyGems' `Gem::Version` does.

use std::cmp::Ordering;

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::numbers::UnboundedInt;

use super::whole_numbers::{all_digits, digit_and_letter_runs, whole_number};
use super::{VersionError, VersionOrder};
use saw_utils::program_text::stripped;

/// One segment of a gem version: a number, or letters, lowered, that mark a prerelease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GemSegment {
    Number(UnboundedInt),
    Letters(String),
}

/// What a gem version sorts by: its segments in order.
pub type RubyGemsSegments = Vec<GemSegment>;

/// The RubyGems ordering.
#[derive(Debug, Clone, Copy, Default)]
pub struct RubyGemsOrder;

impl VersionOrder for RubyGemsOrder {
    type Key = RubyGemsSegments;

    fn key(&self, version: &SurrogateText) -> Result<Option<RubyGemsSegments>, VersionError> {
        let text = version.as_replaced_str();
        let runs = digit_and_letter_runs(stripped(&text))?;
        if runs.is_empty() {
            return Ok(None);
        }
        let mut segments = Vec::with_capacity(runs.len());
        for run in runs {
            segments.push(if all_digits(run) { GemSegment::Number(whole_number(run)?) } else { GemSegment::Letters(run.to_ascii_lowercase()) });
        }
        Ok(Some(segments))
    }

    fn compare(&self, left: &RubyGemsSegments, right: &RubyGemsSegments) -> Ordering {
        let zero = GemSegment::Number(UnboundedInt::default());
        for at in 0..left.len().max(right.len()) {
            let (mine, theirs) = (left.get(at).unwrap_or(&zero), right.get(at).unwrap_or(&zero));
            let order = match (mine, theirs) {
                (GemSegment::Letters(mine), GemSegment::Letters(theirs)) => mine.cmp(theirs),
                (GemSegment::Letters(_), GemSegment::Number(_)) => Ordering::Less,
                (GemSegment::Number(_), GemSegment::Letters(_)) => Ordering::Greater,
                (GemSegment::Number(mine), GemSegment::Number(theirs)) => mine.cmp(theirs),
            };
            if order != Ordering::Equal {
                return order;
            }
        }
        Ordering::Equal
    }
}
