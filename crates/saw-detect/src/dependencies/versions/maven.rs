//! Orders versions as Maven does, for its numbers and standard qualifiers.

use std::cmp::Ordering;

use saw_utils::characters::lowercase_text;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::numbers::UnboundedInt;

use super::whole_numbers::{all_digits, digit_and_letter_runs, whole_number};
use super::{VersionError, VersionOrder};
use saw_utils::program_text::stripped;

const RANK_OF_EACH_QUALIFIER: [(&str, i8); 14] = [
    ("alpha", -5),
    ("a", -5),
    ("beta", -4),
    ("b", -4),
    ("milestone", -3),
    ("m", -3),
    ("rc", -2),
    ("cr", -2),
    ("snapshot", -1),
    ("", 0),
    ("ga", 0),
    ("final", 0),
    ("release", 0),
    ("sp", 1),
];
const UNKNOWN_QUALIFIER_RANK: i8 = 100;

/// One item of a Maven version: a number, or a qualifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MavenItem {
    Number(UnboundedInt),
    Qualifier(String),
}

/// What a Maven version sorts by: its items in order.
pub type MavenItems = Vec<MavenItem>;

/// The Maven ordering.
#[derive(Debug, Clone, Copy, Default)]
pub struct MavenOrder;

impl VersionOrder for MavenOrder {
    type Key = MavenItems;

    fn key(&self, version: &SurrogateText) -> Result<Option<MavenItems>, VersionError> {
        let text = lowercase_text(stripped(&version.as_replaced_str()));
        let mut items = Vec::new();
        for run in digit_and_letter_runs(&text)? {
            items.push(if all_digits(run) { MavenItem::Number(whole_number(run)?) } else { MavenItem::Qualifier(run.to_string()) });
        }
        Ok((!items.is_empty()).then_some(items))
    }

    fn compare(&self, left: &MavenItems, right: &MavenItems) -> Ordering {
        for at in 0..left.len().max(right.len()) {
            let order = match (left.get(at), right.get(at)) {
                (Some(mine), Some(theirs)) => item_order(mine, theirs),
                (Some(mine), None) => against_absent(mine),
                (None, Some(theirs)) => against_absent(theirs).reverse(),
                (None, None) => Ordering::Equal,
            };
            if order != Ordering::Equal {
                return order;
            }
        }
        Ordering::Equal
    }
}

/// Rank a qualifier. Takes it. Returns its rank, the unknown rank for one Maven does not name.
fn rank_of(qualifier: &str) -> i8 {
    RANK_OF_EACH_QUALIFIER.iter().find(|(name, _)| *name == qualifier).map_or(UNKNOWN_QUALIFIER_RANK, |(_, rank)| *rank)
}

/// Order two present items: numbers above qualifiers, numbers by value, qualifiers by rank and an
/// unknown one by its text. Takes both. Returns the ordering.
fn item_order(mine: &MavenItem, theirs: &MavenItem) -> Ordering {
    match (mine, theirs) {
        (MavenItem::Number(mine), MavenItem::Number(theirs)) => mine.cmp(theirs),
        (MavenItem::Number(_), MavenItem::Qualifier(_)) => Ordering::Greater,
        (MavenItem::Qualifier(_), MavenItem::Number(_)) => Ordering::Less,
        (MavenItem::Qualifier(mine), MavenItem::Qualifier(theirs)) => {
            let text_when_unknown = |qualifier: &String| if rank_of(qualifier) == UNKNOWN_QUALIFIER_RANK { qualifier.clone() } else { String::new() };
            (rank_of(mine), text_when_unknown(mine)).cmp(&(rank_of(theirs), text_when_unknown(theirs)))
        }
    }
}

/// Order a present item against the item a shorter version lacks: zero and the release qualifiers
/// equal it, alpha to snapshot sort below it, `sp` and unknown qualifiers above. Takes the item.
/// Returns the ordering.
fn against_absent(item: &MavenItem) -> Ordering {
    match item {
        MavenItem::Number(number) => number.cmp(&UnboundedInt::default()),
        MavenItem::Qualifier(qualifier) => rank_of(qualifier).cmp(&0),
    }
}
