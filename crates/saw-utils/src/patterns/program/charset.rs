//! Builds a bracketed class as Python's `_optimize_charset` does, lowered characters and further
//! cases included when the class ignores case, and tests a character against it.

use crate::characters::{ascii_lowercase, is_ascii_cased, is_cased, is_decimal, is_space, is_word, lowercase, other_cases};

use crate::patterns::PatternError;
use crate::patterns::syntax::{Category, ClassItem, Flags};

const BASIC_PLANE: u32 = 0x1_0000;

/// A test the class keeps beside its code points.
#[derive(Clone, Copy, Debug)]
enum Member {
    Range(u32, u32),
    Category(Category, bool),
}

/// A compiled class: sorted ranges of code points, further members, and whether it is negated.
#[derive(Clone, Debug, Default)]
pub(crate) struct CharSet {
    negated: bool,
    ranges: Vec<(u32, u32)>,
    members: Vec<Member>,
}

/// Tell whether a code point is in a class Python names by an escape. Takes the class, whether it
/// reads Unicode and the code point. Returns the answer, a lone surrogate in no digit, space or word
/// class.
fn in_category(category: Category, unicode: bool, point: u32) -> bool {
    let (digit, space, word) = match char::from_u32(point) {
        None => (false, false, false),
        Some(ch) if unicode => (is_decimal(ch), is_space(ch), is_word(ch)),
        Some(ch) => (ch.is_ascii_digit(), matches!(ch, '\t'..='\r' | ' '), ch.is_ascii_alphanumeric() || ch == '_'),
    };
    match category {
        Category::Digit => digit,
        Category::NotDigit => !digit,
        Category::Space => space,
        Category::NotSpace => !space,
        Category::Word => word,
        Category::NotWord => !word,
    }
}

impl CharSet {
    /// Build a class of literal characters. Takes them and whether the class is negated. Returns it.
    pub(crate) fn of(literals: &[char], negated: bool) -> CharSet {
        let mut set = CharSet { negated, ..CharSet::default() };
        set.ranges = merged(literals.iter().map(|ch| (u32::from(*ch), u32::from(*ch))).collect());
        set
    }

    /// Tell whether a code point is in the class. Takes the code point, already lowered when the
    /// class compares lowered characters. Returns the answer.
    pub(crate) fn contains(&self, code: u32) -> bool {
        let index = self.ranges.partition_point(|(_, last)| *last < code);
        let found = self.ranges.get(index).is_some_and(|(first, _)| *first <= code)
            || self.members.iter().any(|member| match member {
                Member::Range(first, last) => (*first..=*last).contains(&code),
                Member::Category(category, unicode) => in_category(*category, *unicode, code),
            });
        found != self.negated
    }
}

/// Merge ranges into sorted ranges that neither overlap nor touch. Takes the ranges. Returns them.
fn merged(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    ranges.sort_unstable();
    let mut out: Vec<(u32, u32)> = Vec::new();
    for (first, last) in ranges {
        match out.last_mut() {
            Some((_, end)) if first <= end.saturating_add(1) => *end = (*end).max(last),
            _ => out.push((first, last)),
        }
    }
    out
}

fn beyond_the_basic_plane() -> PatternError {
    PatternError::Unsupported("a character beyond the Basic Multilingual Plane in a class that ignores case".to_string())
}

/// Build a class. Takes its members and the flags in force. Returns the class and whether it holds a
/// character with case, which makes it compare lowered characters.
pub(crate) fn build(items: &[ClassItem], flags: Flags) -> Result<(CharSet, bool), PatternError> {
    let unicode = flags.has(Flags::UNICODE);
    let (ignore_case, mut has_case) = (flags.has(Flags::IGNORE_CASE), false);
    let lower = |code: u32| char::from_u32(code).map_or(code, |ch| u32::from(if unicode { lowercase(ch) } else { ascii_lowercase(ch) }));
    let cased = |code: u32| char::from_u32(code).is_some_and(|ch| if unicode { is_cased(ch) } else { is_ascii_cased(ch) });
    let (mut set, mut codes) = (CharSet::default(), Vec::new());
    let add_lowered = |code: u32, codes: &mut Vec<(u32, u32)>| -> Result<(), PatternError> {
        let lowered = lower(code);
        let further = char::from_u32(lowered).filter(|_| unicode).map_or(&[][..], other_cases);
        for code in std::iter::once(lowered).chain(further.iter().map(|ch| u32::from(*ch))) {
            if code >= BASIC_PLANE {
                return Err(beyond_the_basic_plane());
            }
            codes.push((code, code));
        }
        Ok(())
    };
    for item in items {
        match *item {
            ClassItem::Negate => set.negated = true,
            ClassItem::Category(category) => set.members.push(Member::Category(category, unicode)),
            ClassItem::Literal(code) if ignore_case => {
                add_lowered(code, &mut codes)?;
                has_case |= cased(lower(code));
            }
            ClassItem::Range(first, last) if ignore_case => {
                if last >= BASIC_PLANE {
                    return Err(beyond_the_basic_plane());
                }
                for code in first..=last {
                    add_lowered(code, &mut codes)?;
                }
                has_case = has_case || (first..=last).any(cased);
            }
            ClassItem::Literal(code) => codes.push((code, code)),
            ClassItem::Range(first, last) => set.members.push(Member::Range(first, last)),
        }
    }
    set.ranges = merged(codes);
    Ok((set, has_case))
}
